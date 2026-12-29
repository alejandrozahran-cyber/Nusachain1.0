"""ZaraX Layer-3 AI Smart Contract & Rollup Watchdog Auditor."""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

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

from nusa_client import NusaClient, compute_l2_state_root, hash_unsigned_tx  # noqa: E402
from challenge_journal import ChallengeJournal  # noqa: E402
from security import (  # noqa: E402
    ApiKeyAuthMiddleware,
    AuditRequest,
    MAX_BODY_BYTES,
    MAX_CONTRACT_CODE_CHARS,
    MaxBodySizeMiddleware,
    StrictJSONMiddleware,
    ScanRequest,
    bound_json_depth,
    sanitize_path_segment,
    validate_json_strings,
)

MAX_CHALLENGED_BATCHES = 1000
MAX_L2_STORAGE_WRITES = 1024  # l2-vm/src/lib.rs
# The VM bounds raw output at 64 KiB; lossy UTF-8 rendering may expand
# one invalid byte to a three-byte replacement character.
MAX_L2_RENDERED_OUTPUT_BYTES = 3 * 64 * 1024
# Rust char::is_whitespace (Unicode White_Space), rather than Python's
# strip() which also removes U+001C..U+001F.
_RUST_WHITESPACE = "".join(chr(i) for i in (
    *range(9, 14), 32, 133, 160, 5760, *range(8192, 8203),
    8232, 8233, 8239, 8287, 12288,
))
MAX_U128 = (1 << 128) - 1
MAX_CHALLENGES_PER_SCAN = 8
CHALLENGE_RETRY_BASE_SECS = 30
CHALLENGE_RETRY_MAX_SECS = 300
MAX_BATCH_TXS = 1000  # src/rpc/rollups.rs
MAX_L2_ADDRESS_LEN = 256  # src/rpc/rollups.rs
MAX_L2_TX_DATA_BYTES = 256 * 1024  # src/rpc/rollups.rs
MAX_L2_TX_HASH_LEN = 128  # offline replay identity budget
OPTIMISTIC_CHALLENGE_SECS = 604_800
WATCHDOG_DEADLINE_ALERT_SECS = 300
KNOWN_ROLLUP_TYPES = {"Optimistic", "ZkRollup", "Sovereign"}


def _watchdog_poll_seconds() -> float:
    value = float(os.getenv("AUDITOR_POLL_SECS", "15"))
    if not math.isfinite(value) or not 0 <= value <= 3600:
        raise ValueError("AUDITOR_POLL_SECS must be finite and in 0..3600")
    return value


class ScanBusy(RuntimeError):
    """Another scan owns the challenge lock; callers must retry later."""


def _bounded_uint(value: Any) -> int:
    """The Rust snapshot serializes u128 as integer or decimal string."""
    if type(value) is int:
        parsed = value
    elif isinstance(value, str) and 0 < len(value) <= 39 and value.isascii() and value.isdecimal():
        parsed = int(value)
    else:
        raise ValueError("invalid unsigned integer")
    if not 0 <= parsed <= MAX_U128:
        raise ValueError("unsigned integer out of range")
    return parsed


class ReplayCoverageLimit(ValueError):
    """Python cannot reproduce an exact Rust serialization for this input."""


class BatchExecutionAnomaly(Exception):
    """Raised when deterministic batch re-execution hits an invalid state transition."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class Finding:
    """One structured static-analysis finding.

    ``line`` is 1-based in the submitted source; ``evidence`` is the
    original source line (trimmed). This is heuristic static analysis,
    not a proof of (in)security.
    """

    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    line: int
    evidence: str
    function: Optional[str] = None
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "line": self.line,
            "evidence": self.evidence,
            "function": self.function,
            "recommendation": self.recommendation,
        }


@dataclass
class AuditResult:
    contract_address: str
    risk_score: float
    vulnerabilities: List[str]
    is_safe: bool
    recommendations: List[str]
    confidence: float
    # Additive fields (backward compatible): structured findings.
    findings: List[Finding] = field(default_factory=list)
    language: str = "unknown"  # solidity | wat | unknown
    analyzed: bool = False
    # Known incomplete coverage, not a claim of complete semantic analysis
    # when false. The compatibility is_safe bit remains heuristic only.
    coverage_limited: bool = True


# ---------------------------------------------------------------------------
# Structured static-analysis rule engine for contract source text.
#
# Input reality: POST /audit receives a free-form ``contract_code`` string
# (security.AuditRequest, <=128 KiB). No language is declared and the repo
# contains no .sol/.wat samples; the previous 3 regexes were Solidity-shaped
# (selfdestruct / onlyOwner / _mint), and ZaraX contracts themselves are WASM
# modules (src/vm/wasm.rs). So this engine analyzes Solidity-like source in
# depth and WAT module text with a structural s-expression parser (see
# the WAT section below; host-import ground truth is src/vm/wasm.rs).
# Binary/hex/unrecognized/malformed input is reported as unanalyzable
# (fail closed) instead of "safe".
#
# Method: strip comments/strings (preserving offsets/lines), parse contract
# / state-variable / function / modifier structure with brace matching, then
# run per-function ordering and context checks (checks-effects-interactions,
# return-value use, access-control presence, ...). Inherited members are
# not resolved (single-file input); unknown assignment targets that are not
# locals/params are treated as presumed state writes.
# ---------------------------------------------------------------------------

_SEVERITY_WEIGHT = {"critical": 40.0, "high": 30.0, "medium": 15.0, "low": 5.0, "info": 0.0}

_RULE_RECOMMENDATIONS = {
    "NUSA000": "Submit analyzable contract source (Solidity-like or WAT text); binary/hex cannot be source-audited here.",
    "NUSA001": "Apply checks-effects-interactions (write state before the external call) and/or a nonReentrant guard.",
    "NUSA002": "Check the return value (require/if on the success flag) or use a reverting wrapper such as SafeERC20.",
    "NUSA003": "Gate the function with an access-control modifier (onlyOwner/onlyRole) or an explicit msg.sender check.",
    "NUSA004": "Authenticate with msg.sender, never tx.origin (phishing / intermediate-contract bypass).",
    "NUSA005": "Avoid delegatecall to user-controlled targets; pin the implementation as immutable and gate upgrades.",
    "NUSA006": "Remove selfdestruct, or gate it behind strong access control and a timelock; it can strand user funds.",
    "NUSA007": "Do not use block.timestamp for equality/modulo decisions; miners can shift it within a window.",
    "NUSA008": "Use Solidity >=0.8 checked arithmetic or SafeMath; keep unchecked blocks to provably bounded math.",
    "NUSA009": "Use a verifiable randomness source (e.g. commit-reveal / VRF); block data is miner-influenceable.",
    "NUSA010": "Cap privileged minting and segregate owner withdrawals from user funds; consider a timelock/multisig.",
    "NUSA011": "Pin an exact, recent compiler version (>=0.8) instead of a floating pragma.",
    "NUSA013": "Protect initialize() with an initializer guard and set the owner atomically at deployment.",
    "NUSA014": "Audit inline assembly manually; prefer Solidity so compiler checks apply, and gate privileged opcodes.",
    "NUSA015": "Reject address(0) for owner/admin/treasury/implementation setters.",
    "NUSA016": "Multiply before dividing to avoid precision loss (with overflow checks).",
    "NUSA101": "Declare a maximum memory size so the module cannot grow memory without bound.",
    "NUSA102": "Do not export mutable globals; expose state through checked functions instead.",
    "NUSA103": "Import only the documented nusa.* host functions with their exact signatures; unknown imports are rejected at deploy and imply unknown host capability.",
    "NUSA104": "Gate sensitive exported functions with a caller/owner check before any state mutation, or do not export them.",
    "NUSA105": "Write state before calling host/indirect targets (checks-effects-interactions) so a callback cannot observe stale state.",
    "NUSA106": "Check the returned status (host imports return -1/-2 on failure; memory.grow returns -1) instead of dropping it.",
    "NUSA107": "Prefer direct calls; if indirect dispatch is needed, keep the table private and validate indices.",
    "NUSA108": "Do not export the function table; the host can inspect and replace dispatch targets.",
    "NUSA109": "Keep instantiation side-effect free; move setup into an explicitly called, gated initializer.",
    "NUSA110": "Give the loop a reachable exit condition; an unconditional repeat burns all fuel.",
    "NUSA111": "Size active data/elem segments to the declared memory/table minimum so instantiation cannot trap.",
    "NUSA112": "Export the memory as \"memory\" when importing host functions that read/write it.",
    "NUSA113": "This construct was only partially modeled; review it manually — confidence was reduced, not hidden.",
}

_ACCESS_MODIFIER_RE = re.compile(
    r"^(only[A-Z_]\w*|onlyOwner|onlyAdmin|onlyRole|onlyGovernance|onlyMinter|"
    r"onlyPauser|onlyOperator|onlyProxyAdmin|requiresAuth|auth|restricted)$"
)
_SENSITIVE_NAME_RE = re.compile(
    r"^(mint|burn|pause|unpause|set\w+|update\w+|change\w+|transferOwnership|"
    r"renounceOwnership|upgrade\w*|sweep|rescue\w*|withdrawAll|drain|destroy|"
    r"kill|grantRole|revokeRole|addMinter|removeMinter|initialize|reinitialize)$",
    re.IGNORECASE,
)
_EXT_CALL_RE = re.compile(
    r"\.\s*(call|delegatecall|staticcall|send|transferFrom|safeTransferFrom|"
    r"safeTransfer|transfer|safeMint|approve)\s*(?:\{[^{}]*\})?\s*\("
)
_KEYWORDS = {
    "if", "else", "for", "while", "return", "require", "assert", "revert",
    "emit", "new", "delete", "true", "false", "this", "super", "msg",
    "block", "tx", "address", "uint", "int", "bool", "bytes", "string",
    "memory", "calldata", "storage", "payable", "unchecked", "assembly",
    "type", "abi", "gasleft", "blockhash", "keccak256", "sha256",
}


def _strip_comments_and_strings(src: str) -> Tuple[str, List[Tuple[int, str]]]:
    """Blank comments/literals, preserving offsets and reporting incomplete lexing."""
    out = list(src)
    errors: List[Tuple[int, str]] = []
    i, n = 0, len(src)
    while i < n:
        two = src[i : i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j == -1 else j
        elif two == "/*":
            j = src.find("*/", i + 2)
            if j == -1:
                errors.append((i, "unterminated block comment"))
                j = n
            else:
                j += 2
        elif src[i] in "\"'":
            quote = src[i]
            j = i + 1
            closed = False
            while j < n:
                if src[j] == quote:
                    j += 1
                    closed = True
                    break
                if src[j] in "\r\n":
                    break
                if src[j] == "\\":
                    j += 1
                    if j >= n or src[j] in "\r\n":
                        break
                j += 1
            if not closed:
                errors.append((i, "unterminated or unsupported string literal"))
        else:
            i += 1
            continue
        for k in range(i, min(j, n)):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out), errors


def _delimiter_error(src: str) -> Optional[Tuple[int, str]]:
    """Check ordered nesting outside literals/comments, not Solidity grammar."""
    opens = {"(": ")", "[": "]", "{": "}"}
    stack: List[Tuple[str, int]] = []
    for i, ch in enumerate(src):
        if ch in opens:
            stack.append((ch, i))
        elif ch in ")]}":
            if not stack or opens[stack[-1][0]] != ch:
                return i, "mismatched structural delimiter"
            stack.pop()
    if stack:
        return stack[-1][1], "unclosed structural delimiter"
    return None


def _match_delim(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Index of the matching close delimiter, or -1 if unbalanced."""
    depth = 0
    for i in range(open_idx, len(src)):
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level(text: str) -> List[str]:
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


@dataclass
class _Function:
    name: str
    kind: str  # function | constructor | receive | fallback | modifier
    params: List[str]
    param_types: Dict[str, str]
    header: str
    visibility: str
    modifiers: List[str]
    body_start: int  # offset of '{' or -1
    body_end: int  # offset of matching '}' or -1
    decl_offset: int


class _SourceModel:
    def __init__(self, original: str) -> None:
        self.original = original
        self.lines = original.splitlines() or [""]
        self._line_starts = [0]
        for m in re.finditer("\n", original):
            self._line_starts.append(m.end())
        stripped, self.structural_errors = _strip_comments_and_strings(original)
        delimiter_error = _delimiter_error(stripped)
        if delimiter_error is not None:
            self.structural_errors.append(delimiter_error)
        # Mask inline-assembly bodies for the Solidity rules (Yul call/sstore
        # are not Solidity expressions); assembly is checked by its own rule.
        self.assembly_spans: List[Tuple[int, int]] = []
        for m in re.finditer(r"\bassembly\b[^{;]*\{", stripped):
            open_idx = stripped.index("{", m.start())
            close_idx = _match_delim(stripped, open_idx, "{", "}")
            if close_idx != -1:
                self.assembly_spans.append((open_idx, close_idx))
        chars = list(stripped)
        for a, b in self.assembly_spans:
            for k in range(a, b + 1):
                if chars[k] != "\n":
                    chars[k] = " "
        self.src = "".join(chars)
        self.stripped = stripped
        self.functions: List[_Function] = []
        self.modifier_bodies: Dict[str, str] = {}
        self.state_vars: Set[str] = set()
        self.immutable_vars: Set[str] = set()
        self.contracts: List[str] = []
        self.pragma: Optional[str] = None
        self.pragma_offset = 0
        self.balanced = not self.structural_errors
        self._parse()

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def evidence(self, offset: int) -> str:
        line = self.line_of(offset)
        text = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        return text[:160]

    # -- parsing -----------------------------------------------------------
    def _parse(self) -> None:
        src = self.src
        pm = re.search(r"\bpragma\s+solidity\s+([^;]+);", src)
        if pm:
            self.pragma = pm.group(1).strip()
            self.pragma_offset = pm.start()
        for m in re.finditer(r"\b(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)", src):
            self.contracts.append(m.group(1))
        self._parse_functions()
        self._parse_state_vars()

    def _parse_functions(self) -> None:
        src = self.src
        for m in re.finditer(r"\b(function|constructor|receive|fallback|modifier)\b", src):
            kind = m.group(1)
            pos = m.end()
            name = kind
            if kind == "function":
                nm = re.match(r"\s*(\w+)?\s*\(", src[pos:])
                if not nm:
                    continue
                name = nm.group(1) or "fallback"
                paren = pos + nm.end() - 1
            elif kind == "modifier":
                nm = re.match(r"\s*(\w+)\s*(\()?", src[pos:])
                if not nm:
                    continue
                name = nm.group(1)
                paren = pos + nm.end() - 1 if nm.group(2) else -1
            else:
                nm = re.match(r"\s*\(", src[pos:])
                if not nm:
                    continue
                paren = pos + nm.end() - 1
            params: List[str] = []
            param_types: Dict[str, str] = {}
            after = pos
            if paren != -1:
                close = _match_delim(src, paren, "(", ")")
                if close == -1:
                    continue
                for part in _split_top_level(src[paren + 1 : close]):
                    ids = re.findall(r"[A-Za-z_]\w*", part)
                    ids = [i for i in ids if i not in ("memory", "calldata", "storage", "indexed", "payable")]
                    if len(ids) >= 2:
                        params.append(ids[-1])
                        param_types[ids[-1]] = ids[0]
                    elif len(ids) == 1 and kind == "modifier":
                        params.append(ids[0])
                after = close + 1
            # Header runs until '{' (body) or ';' (interface declaration).
            brace = src.find("{", after)
            semi = src.find(";", after)
            if semi != -1 and (brace == -1 or semi < brace):
                header, body_start, body_end = src[after:semi], -1, -1
            elif brace != -1:
                header = src[after:brace]
                body_start = brace
                body_end = _match_delim(src, brace, "{", "}")
                if body_end == -1:
                    body_end = len(src) - 1
            else:
                continue
            visibility = "unspecified"
            for vis in ("public", "external", "internal", "private"):
                if re.search(rf"\b{vis}\b", header):
                    visibility = vis
                    break
            header_no_returns = re.sub(r"\breturns\s*\([^)]*\)", " ", header)
            modifiers = []
            for tok in re.findall(r"([A-Za-z_]\w*)\s*(?:\([^)]*\))?", header_no_returns):
                if tok not in (
                    "public", "external", "internal", "private", "view", "pure",
                    "payable", "virtual", "override", "memory", "calldata",
                ):
                    modifiers.append(tok)
            fn = _Function(
                name=name, kind=kind, params=params, param_types=param_types,
                header=header, visibility=visibility, modifiers=modifiers,
                body_start=body_start, body_end=body_end, decl_offset=m.start(),
            )
            if kind == "modifier":
                if body_start != -1:
                    self.modifier_bodies[name] = src[body_start : body_end + 1]
            else:
                self.functions.append(fn)

    def _parse_state_vars(self) -> None:
        # Mask function/modifier bodies, then read contract-level declarations.
        chars = list(self.src)
        spans = [(f.body_start, f.body_end) for f in self.functions if f.body_start != -1]
        for m in re.finditer(r"\bmodifier\s+\w+\s*(?:\([^)]*\))?[^{;]*\{", self.src):
            open_idx = self.src.index("{", m.start())
            close_idx = _match_delim(self.src, open_idx, "{", "}")
            if close_idx != -1:
                spans.append((open_idx, close_idx))
        for a, b in spans:
            for k in range(a, min(b + 1, len(chars))):
                if chars[k] != "\n":
                    chars[k] = " "
        masked = "".join(chars)
        for cm in re.finditer(r"\b(?:contract|library|interface)\s+\w+[^{]*\{", masked):
            open_idx = masked.index("{", cm.start())
            close_idx = _match_delim(masked, open_idx, "{", "}")
            if close_idx == -1:
                continue
            inner = masked[open_idx + 1 : close_idx]
            # Drop nested blocks (struct/enum bodies) before splitting on ';'.
            inner_chars = list(inner)
            depth = 0
            for i, ch in enumerate(inner):
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth = max(0, depth - 1)
                elif depth > 0 and ch != "\n":
                    inner_chars[i] = " "
            for decl in "".join(inner_chars).split(";"):
                decl = decl.strip()
                if not decl or re.match(
                    r"(event|error|using|struct|enum|function|modifier|constructor|pragma|import)\b",
                    decl,
                ):
                    continue
                # Declaration: <type> [visibility/mutability]* <name> [= ...]
                dm = re.match(
                    r"(?:mapping\s*\(.*\)|[\w.\[\]]+(?:\s*\[\s*\])?)\s+"
                    r"((?:(?:public|private|internal|immutable|constant|override|transient)\s+)*)"
                    r"(\w+)\s*(?:=.*)?$",
                    decl,
                    re.DOTALL,
                )
                if dm and dm.group(2) not in _KEYWORDS:
                    self.state_vars.add(dm.group(2))
                    if "immutable" in dm.group(1) or "constant" in dm.group(1):
                        self.immutable_vars.add(dm.group(2))

    # -- per-function helpers ---------------------------------------------
    def body(self, fn: _Function) -> str:
        if fn.body_start == -1:
            return ""
        return self.src[fn.body_start : fn.body_end + 1]

    def locals_of(self, fn: _Function) -> Set[str]:
        body = self.body(fn)
        locals_ = set(fn.params)
        for m in re.finditer(
            r"\b(?:u?int\d*|address|bool|bytes\d*|string|var)\s+(?:payable\s+)?(\w+)\s*(?:=|;|,|\))",
            body,
        ):
            locals_.add(m.group(1))
        for m in re.finditer(r"\b[A-Z]\w*(?:\[\])?\s+(?:memory\s+|calldata\s+|storage\s+)?(\w+)\s*=", body):
            locals_.add(m.group(1))
        for m in re.finditer(r"\(\s*(?:bool|address|u?int\d*|bytes\d*)\s+(\w+)", body):
            locals_.add(m.group(1))
        return locals_

    def state_writes(self, fn: _Function) -> List[Tuple[int, str]]:
        """(absolute offset, var) for writes to state (or presumed-state) vars."""
        body = self.body(fn)
        base = fn.body_start
        locals_ = self.locals_of(fn)
        writes: List[Tuple[int, str]] = []
        patterns = [
            r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*){0,2}(\+\+|--|\+=|-=|\*=|/=|%=|=(?!=))",
            r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*\w+\s*(?:\[[^\]]*\]\s*)?(\+=|-=|\*=|/=|=(?!=))",
            r"\bdelete\s+([A-Za-z_]\w*)",
            r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*(?:push|pop)\s*\(",
            r"(?:\+\+|--)\s*([A-Za-z_]\w*)",
        ]
        for pat in patterns:
            for m in re.finditer(pat, body):
                var = m.group(1)
                if var in _KEYWORDS or var in locals_:
                    continue
                if self.state_vars and var not in self.state_vars:
                    # Contract known: only declared state vars count, plus
                    # well-known inherited names.
                    if var not in ("owner", "_owner", "paused", "_paused", "totalSupply", "_totalSupply"):
                        continue
                writes.append((base + m.start(), var))
        writes.sort()
        # Dedupe same offset from overlapping patterns.
        deduped: List[Tuple[int, str]] = []
        seen = set()
        for off, var in writes:
            if off not in seen:
                seen.add(off)
                deduped.append((off, var))
        return deduped

    def external_calls(self, fn: _Function) -> List[Tuple[int, str, str, int]]:
        """(absolute offset of '.', kind, receiver text, arg count)."""
        body = self.body(fn)
        base = fn.body_start
        calls = []
        for m in _EXT_CALL_RE.finditer(body):
            paren = base + m.end() - 1
            close = _match_delim(self.src, paren, "(", ")")
            argc = 0
            if close != -1:
                inner = self.src[paren + 1 : close].strip()
                argc = len(_split_top_level(inner)) if inner else 0
            # Receiver: text back to the previous statement boundary.
            start = max(body.rfind(";", 0, m.start()), body.rfind("{", 0, m.start()),
                        body.rfind("}", 0, m.start()))
            receiver = body[start + 1 : m.start()].strip()
            calls.append((base + m.start(), m.group(1), receiver, argc))
        return calls

    def has_access_control(self, fn: _Function) -> bool:
        for mod in fn.modifiers:
            if _ACCESS_MODIFIER_RE.match(mod):
                return True
            mod_body = self.modifier_bodies.get(mod, "")
            if re.search(r"msg\.sender|_msgSender\(\)|hasRole|_check", mod_body):
                return True
        body = self.body(fn)
        if re.search(r"\b(?:require|assert)\s*\([^;]*(?:msg\.sender|_msgSender\(\)|hasRole\s*\()", body):
            return True
        if re.search(r"\bif\s*\([^;]*(?:msg\.sender|_msgSender\(\))[^;]*\)\s*(?:\{[^}]*\})?\s*(?:revert|return)", body):
            return True
        if re.search(r"\b_(?:checkOwner|checkRole|onlyOwner|checkAdmin)\s*\(", body):
            return True
        return False


# ---------------------------------------------------------------------------
# WAT (WebAssembly text) analysis.
#
# A real s-expression parser (WAT comments ;; and nested (; ;) block
# comments, string escapes incl. \hh and \u{...}, folded and plain
# instructions, inline import/export abbreviations) builds a structural
# model: types, imports, functions, memories, tables, globals, exports,
# start, elem and data segments. Rules then run over resolved references
# (by $id or index) and flattened instruction streams, so dangerous
# patterns hidden behind nesting, folding, numeric indices or escaped
# names are still seen, while patterns inside comments/data strings are
# not. Anything the parser cannot understand (unbalanced input,
# unterminated string/comment, unknown module field, undefined or
# duplicate reference, binary/quote module) fails closed: analyzed=False
# with NUSA000, never "safe". Recognized-but-partially-modeled constructs
# (GC/rec/tag types, unknown opcodes) lower the coverage-derived
# confidence instead of being silently skipped.
#
# Host-import ground truth is src/vm/wasm.rs: ZaraX contracts may import
# only nusa.input_len/input_read/caller_len/caller_read/storage_* and
# flash-loan borrowers only
# nusa.balance/loan_amount/fee_amount/repay_amount/transfer/
# callback_data_len/callback_data/flash_loan, with exact signatures.
# Any other import is rejected at deploy validation and is flagged here
# as unknown host capability. This remains heuristic static analysis,
# not a proof of (in)security: e.g. access control performed inside the
# host or via caller identity the module cannot see is not modeled.
# ---------------------------------------------------------------------------

_WAT_KNOWN_IMPORTS: Dict[str, Tuple[List[str], List[str]]] = {
    # Contract route (contract_import_signature in src/vm/wasm.rs).
    "input_len": ([], ["i32"]),
    "input_read": (["i32"], ["i32"]),
    "caller_len": ([], ["i32"]),
    "caller_read": (["i32"], ["i32"]),
    "storage_len": (["i32", "i32"], ["i32"]),
    "storage_delete": (["i32", "i32"], ["i32"]),
    "storage_get": (["i32", "i32", "i32"], ["i32"]),
    "storage_set": (["i32", "i32", "i32", "i32"], ["i32"]),
    # Flash-loan borrower route (flash_import_signature).
    "balance": ([], ["i64"]),
    "loan_amount": ([], ["i64"]),
    "fee_amount": ([], ["i64"]),
    "repay_amount": ([], ["i64"]),
    "transfer": (["i32", "i32", "i64"], ["i32"]),
    "callback_data_len": ([], ["i32"]),
    "callback_data": (["i32"], ["i32"]),
    "flash_loan": (["i64"], ["i32"]),
}
# Imports that read/write the exported "memory" (host requirement).
_WAT_MEMORY_IMPORTS = {
    "input_read", "caller_read", "storage_len", "storage_get", "storage_set",
    "storage_delete", "transfer", "callback_data",
}
_WAT_ENTRYPOINTS = {"nusa_execute", "run", "_start", "on_flash_loan"}
_WAT_SENSITIVE_RE = re.compile(
    r"^(mint|burn|pause|unpause|set|update|change|upgrade|sweep|rescue|"
    r"withdraw|drain|destroy|kill|grant|revoke|initialize|reinitialize|"
    r"transfer|selfdestruct|suicide|delegatecall|admin|owner)(_|$)"
)
_WAT_AUTH_RE = re.compile(
    r"(caller|msg_sender|sender|check_owner|only_owner|require_owner|"
    r"is_owner|auth|verify_owner|check_admin|only_admin)"
)
_WAT_MUTATING_IMPORTS = {"storage_set", "storage_delete", "transfer"}
_WAT_VALUE_IMPORTS = {"transfer", "flash_loan"}


class _WatParseError(Exception):
    def __init__(self, offset: int, message: str) -> None:
        super().__init__(message)
        self.offset = offset
        self.message = message


@dataclass
class _WatNode:
    kind: str  # list | atom | string
    value: str = ""
    offset: int = 0
    children: List["_WatNode"] = field(default_factory=list)
    data_bytes: bytes = b""

    @property
    def head(self) -> str:
        if self.kind == "list" and self.children and self.children[0].kind == "atom":
            return self.children[0].value
        return ""


def _wat_tokenize(code: str) -> List[_WatNode]:
    """Tokenize WAT into '(' / ')' / atom / string nodes (flat list)."""
    tokens: List[_WatNode] = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch in " \t\r\n\x0c":
            i += 1
        elif code.startswith(";;", i):
            j = code.find("\n", i)
            i = n if j == -1 else j
        elif code.startswith("(;", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if code.startswith("(;", j):
                    depth += 1
                    j += 2
                elif code.startswith(";)", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth:
                raise _WatParseError(i, "unterminated block comment")
            i = j
        elif ch in "()":
            tokens.append(_WatNode("atom", ch, i))
            i += 1
        elif ch == '"':
            start = i
            i += 1
            raw = bytearray()
            closed = False
            while i < n:
                c = code[i]
                if c == '"':
                    i += 1
                    closed = True
                    break
                if c == "\n" or ord(c) < 0x20:
                    raise _WatParseError(i, "control character in string literal")
                if c == "\\":
                    esc = code[i + 1 : i + 2]
                    simple = {"t": 9, "n": 10, "r": 13, '"': 34, "'": 39, "\\": 92}
                    if esc in simple:
                        raw.append(simple[esc])
                        i += 2
                    elif esc == "u" and code[i + 2 : i + 3] == "{":
                        end = code.find("}", i + 3)
                        if end == -1:
                            raise _WatParseError(i, "unterminated \\u{...} escape")
                        try:
                            cp = int(code[i + 3 : end].replace("_", ""), 16)
                            raw.extend(chr(cp).encode("utf-8"))
                        except (ValueError, OverflowError):
                            raise _WatParseError(i, "invalid \\u{...} escape")
                        i = end + 1
                    elif re.fullmatch(r"[0-9a-fA-F]{2}", code[i + 1 : i + 3] or ""):
                        raw.append(int(code[i + 1 : i + 3], 16))
                        i += 3
                    else:
                        raise _WatParseError(i, f"invalid string escape '\\{esc}'")
                else:
                    raw.extend(c.encode("utf-8"))
                    i += 1
            if not closed:
                raise _WatParseError(start, "unterminated string literal")
            tokens.append(_WatNode(
                "string", bytes(raw).decode("utf-8", "surrogateescape"),
                start, data_bytes=bytes(raw)))
        else:
            start = i
            while i < n and code[i] not in " \t\r\n\x0c()\"":
                if code.startswith(";;", i) or code.startswith("(;", i):
                    break
                i += 1
            if i == start:  # lone ';' etc.
                raise _WatParseError(i, f"unexpected character {code[i]!r}")
            tokens.append(_WatNode("atom", code[start:i], start))
    return tokens


def _wat_parse_sexprs(tokens: List[_WatNode]) -> List[_WatNode]:
    pos = 0

    def parse_one(depth: int) -> _WatNode:
        nonlocal pos
        if depth > 256:
            raise _WatParseError(tokens[pos].offset, "nesting too deep")
        tok = tokens[pos]
        pos += 1
        if tok.value == "(" and tok.kind == "atom":
            node = _WatNode("list", "", tok.offset)
            while True:
                if pos >= len(tokens):
                    raise _WatParseError(tok.offset, "unbalanced '(' (missing ')')")
                if tokens[pos].kind == "atom" and tokens[pos].value == ")":
                    pos += 1
                    return node
                node.children.append(parse_one(depth + 1))
        if tok.kind == "atom" and tok.value == ")":
            raise _WatParseError(tok.offset, "unbalanced ')'")
        return tok

    out = []
    while pos < len(tokens):
        out.append(parse_one(0))
    return out


def _wat_int(text: str) -> Optional[int]:
    try:
        return int(text.replace("_", ""), 0)
    except ValueError:
        return None


def _wat_norm_name(name: str) -> str:
    """Normalize an export/import/id name for sensitive-name matching."""
    name = name.lstrip("$")
    # camelCase / PascalCase -> snake_case, then drop other separators.
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    name = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").lower()
    return name


@dataclass
class _WatInstr:
    op: str
    offset: int
    operands: List[str] = field(default_factory=list)
    children: List["_WatInstr"] = field(default_factory=list)  # folded operands / condition
    body: List["_WatInstr"] = field(default_factory=list)      # block/loop/if/try then-body
    else_body: List["_WatInstr"] = field(default_factory=list)
    label: Optional[str] = None
    type_ref: Optional[str] = None
    result_count: Optional[int] = None
    unknown: bool = False


_WAT_PLAIN_ONE_OPERAND = {
    "call", "return_call", "local.get", "local.set", "local.tee",
    "global.get", "global.set", "br", "br_if", "ref.func", "throw",
    "rethrow", "data.drop", "elem.drop", "return_call_ref", "call_ref",
}
_WAT_PLAIN_OPT_OPERAND = {
    "memory.grow", "memory.size", "memory.fill", "table.get", "table.set",
    "table.size", "table.grow", "table.fill",
}
_WAT_NUMERIC_SUFFIXES = {
    "const", "add", "sub", "mul", "div_s", "div_u", "div", "rem_s", "rem_u",
    "and", "or", "xor", "shl", "shr_s", "shr_u", "rotl", "rotr", "clz",
    "ctz", "popcnt", "eqz", "eq", "ne", "lt_s", "lt_u", "lt", "gt_s",
    "gt_u", "gt", "le_s", "le_u", "le", "ge_s", "ge_u", "ge", "abs", "neg",
    "ceil", "floor", "trunc", "nearest", "sqrt", "min", "max", "copysign",
    "extend8_s", "extend16_s", "extend32_s", "wrap_i64", "extend_i32_s",
    "extend_i32_u", "convert_i32_s", "convert_i32_u", "convert_i64_s",
    "convert_i64_u", "demote_f64", "promote_f32", "reinterpret_f32",
    "reinterpret_f64", "reinterpret_i32", "reinterpret_i64",
    "trunc_f32_s", "trunc_f32_u", "trunc_f64_s", "trunc_f64_u",
    "trunc_sat_f32_s", "trunc_sat_f32_u", "trunc_sat_f64_s",
    "trunc_sat_f64_u",
}
_WAT_SIMPLE_OPS = {
    "unreachable", "nop", "return", "drop", "select", "ref.is_null",
    "ref.eq", "memory.copy", "memory.init", "table.init", "table.copy",
    "memory.discard", "struct.new", "struct.get", "struct.set",
    "array.new", "array.get", "array.set", "array.len", "array.copy",
    "array.fill", "array.init_data", "array.init_elem",
}


def _wat_known_op(op: str) -> bool:
    if op in _WAT_PLAIN_ONE_OPERAND or op in _WAT_PLAIN_OPT_OPERAND or op in _WAT_SIMPLE_OPS:
        return True
    if op in ("block", "loop", "if", "try", "br_table", "call_indirect",
              "return_call_indirect", "ref.null", "v128.const"):
        return True
    m = re.fullmatch(r"(i32|i64|f32|f64)\.([a-z0-9_]+)", op)
    if m and (m.group(2) in _WAT_NUMERIC_SUFFIXES
              or re.fullmatch(r"(load|store)\d*(_[su])?", m.group(2))):
        return True
    if re.fullmatch(r"(i32|i64)\.atomic\.(load|store|rmw\.[a-z]+)\d*(_[su])?", op):
        return True
    if re.fullmatch(r"memory\.atomic\.(notify|wait32|wait64)", op):
        return True
    if re.fullmatch(r"atomic\.fence", op):
        return True
    if op.startswith("v128.") or re.fullmatch(r"i(8|16|32|64)x(2|4|8|16)\.[a-z0-9_]+", op) \
            or re.fullmatch(r"f(32|64)x(2|4)\.[a-z0-9_]+", op):
        return True
    return False


def _wat_is_mutation_op(op: str) -> bool:
    if op in ("global.set", "memory.grow", "memory.fill", "memory.copy",
              "memory.init", "table.set", "table.grow", "table.fill",
              "table.copy", "table.init", "struct.set", "array.set",
              "array.fill", "array.copy", "array.init_data", "array.init_elem"):
        return True
    if re.fullmatch(r"(i32|i64|f32|f64|v128)\.store\d*(_[su])?", op):
        return True
    if re.fullmatch(r"(i32|i64)\.atomic\.(store|rmw\.[a-z]+)\d*(_[su])?", op):
        return True
    return False


@dataclass
class _WatFunc:
    index: int
    offset: int
    ident: Optional[str] = None
    import_mod: Optional[str] = None
    import_name: Optional[str] = None
    exports: List[str] = field(default_factory=list)
    params: Optional[List[str]] = None
    results: Optional[List[str]] = None
    type_ref: Optional[str] = None
    body_items: List[_WatNode] = field(default_factory=list)
    instrs: List[_WatInstr] = field(default_factory=list)       # tree
    flat: List[_WatInstr] = field(default_factory=list)         # execution order
    calls_external: bool = False
    cei_external: bool = False
    mutates: bool = False

    @property
    def display(self) -> str:
        if self.exports:
            return self.exports[0]
        if self.ident:
            return self.ident
        if self.import_name:
            return f"{self.import_mod}.{self.import_name}"
        return f"func {self.index}"


@dataclass
class _WatEntity:
    """Memory / table / global."""
    kind: str
    index: int
    offset: int
    ident: Optional[str] = None
    import_mod: Optional[str] = None
    import_name: Optional[str] = None
    exports: List[str] = field(default_factory=list)
    minimum: Optional[int] = None
    maximum: Optional[int] = None
    shared: bool = False
    mutable: bool = False
    inline_elem_funcs: List[str] = field(default_factory=list)


class _WatModule:
    def __init__(self, code: str) -> None:
        self.code = code
        self.errors: List[Tuple[int, str]] = []
        self.partial: List[Tuple[int, str]] = []  # recognized, not fully modeled
        self.types: List[Tuple[Optional[str], Optional[List[str]], Optional[List[str]]]] = []
        self.funcs: List[_WatFunc] = []
        self.memories: List[_WatEntity] = []
        self.tables: List[_WatEntity] = []
        self.globals: List[_WatEntity] = []
        self.tags: List[Optional[str]] = []
        self.data_ids: List[Optional[str]] = []
        self.elem_ids: List[Optional[str]] = []
        self.exports: List[Tuple[str, str, str, int]] = []  # name, kind, ref, offset
        self.start_ref: Optional[Tuple[str, int]] = None
        self.elems: List[Dict[str, Any]] = []
        self.datas: List[Dict[str, Any]] = []
        self.fields_total = 0
        self.fields_known = 0
        self.instr_total = 0
        self.instr_known = 0
        self._parse()

    # -- helpers ------------------------------------------------------------
    def error(self, offset: int, message: str) -> None:
        self.errors.append((offset, message))

    @staticmethod
    def _atoms(node: _WatNode) -> List[_WatNode]:
        return [c for c in node.children[1:] if c.kind == "atom"]

    @staticmethod
    def _nodes(node: _WatNode, head: Optional[str] = None) -> List[_WatNode]:
        return [c for c in node.children[1:]
                if c.kind == "list" and (head is None or c.head == head)]

    def _inline_exports_import(self, node: _WatNode):
        exports, imp = [], None
        for child in self._nodes(node):
            if child.head == "export":
                if len(child.children) == 2 and child.children[1].kind == "string":
                    exports.append(child.children[1].value)
                else:
                    self.error(child.offset, "malformed inline export")
            elif child.head == "import":
                if len(child.children) == 3 and all(
                        c.kind == "string" for c in child.children[1:]):
                    imp = (child.children[1].value, child.children[2].value)
                else:
                    self.error(child.offset, "malformed inline import")
        return exports, imp

    @staticmethod
    def _ident(node: _WatNode) -> Optional[str]:
        if len(node.children) > 1 and node.children[1].kind == "atom" \
                and node.children[1].value.startswith("$"):
            return node.children[1].value
        return None

    def _sig_parts(self, node: _WatNode):
        """(type_ref, params|None, results|None) from a func/type-use node."""
        type_ref, params, results = None, None, None
        for child in self._nodes(node):
            if child.head == "type" and len(child.children) >= 2:
                type_ref = child.children[1].value
            elif child.head in ("param", "result"):
                types = [c.value for c in child.children[1:]
                         if c.kind == "atom" and not c.value.startswith("$")]
                # (param $x (ref null $t)) style: count ref nodes too.
                types += ["ref"] * sum(1 for c in child.children[1:] if c.kind == "list")
                if child.head == "param":
                    params = (params or []) + types
                else:
                    results = (results or []) + types
        return type_ref, params, results

    # -- module fields --------------------------------------------------------
    def _parse(self) -> None:
        try:
            top = _wat_parse_sexprs(_wat_tokenize(self.code))
        except _WatParseError as exc:
            self.error(exc.offset, exc.message)
            return
        if len(top) != 1 or top[0].kind != "list" or top[0].head != "module":
            self.error(top[0].offset if top else 0,
                       "expected exactly one (module ...) form")
            return
        module = top[0]
        fields = module.children[1:]
        if fields and fields[0].kind == "atom" and fields[0].value.startswith("$"):
            fields = fields[1:]
        if fields and fields[0].kind == "atom" and fields[0].value in ("binary", "quote"):
            self.error(fields[0].offset,
                       f"(module {fields[0].value} ...) cannot be source-audited")
            return
        for field_node in fields:
            self.fields_total += 1
            if field_node.kind != "list" or not field_node.head:
                self.error(field_node.offset, "malformed module field")
                continue
            handler = {
                "type": self._field_type, "import": self._field_import,
                "func": self._field_func, "memory": self._field_memory,
                "table": self._field_table, "global": self._field_global,
                "export": self._field_export, "start": self._field_start,
                "elem": self._field_elem, "data": self._field_data,
                "tag": self._field_tag, "rec": self._field_rec,
            }.get(field_node.head)
            if handler is None:
                self.error(field_node.offset,
                           f"unrecognized module field '({field_node.head} ...)'")
                continue
            self.fields_known += 1
            handler(field_node)
        self._resolve()

    def _field_rec(self, node: _WatNode) -> None:
        self.partial.append((node.offset, "GC (rec ...) type group parsed for types only"))
        for child in self._nodes(node, "type"):
            self._field_type(child)

    def _field_type(self, node: _WatNode) -> None:
        ident = self._ident(node)
        inner = [c for c in self._nodes(node)]
        if inner and inner[0].head == "func":
            _t, params, results = self._sig_parts(inner[0])
            self.types.append((ident, params or [], results or []))
        else:
            self.partial.append((node.offset, "non-function (GC) type not modeled"))
            self.types.append((ident, None, None))

    def _field_tag(self, node: _WatNode) -> None:
        self.partial.append((node.offset, "exception tag not modeled"))
        self.tags.append(self._ident(node))

    def _make_func(self, node: _WatNode, imp) -> _WatFunc:
        exports, inline_imp = self._inline_exports_import(node)
        if imp is None:
            imp = inline_imp
        type_ref, params, results = self._sig_parts(node)
        fn = _WatFunc(
            index=len(self.funcs), offset=node.offset, ident=self._ident(node),
            import_mod=imp[0] if imp else None,
            import_name=imp[1] if imp else None,
            exports=exports, params=params, results=results, type_ref=type_ref)
        if imp is None:
            items = list(node.children[1:])
            if items and items[0].kind == "atom" \
                    and items[0].value.startswith("$"):
                items = items[1:]  # function identifier only
            fn.body_items = [
                c for c in items
                if not (c.kind == "list" and c.head in
                         ("export", "import", "type", "param", "result", "local"))
            ]
        self.funcs.append(fn)
        return fn

    def _field_func(self, node: _WatNode) -> None:
        self._make_func(node, None)

    def _make_entity(self, kind: str, node: _WatNode, imp) -> _WatEntity:
        exports, inline_imp = self._inline_exports_import(node)
        if imp is None:
            imp = inline_imp
        ent = _WatEntity(
            kind=kind, index=0, offset=node.offset, ident=self._ident(node),
            import_mod=imp[0] if imp else None,
            import_name=imp[1] if imp else None, exports=exports)
        atoms = [c.value for c in self._atoms(node)
                 if not c.value.startswith("$")]
        if kind in ("memory", "table"):
            numbers = [v for v in (_wat_int(a) for a in atoms) if v is not None]
            ent.shared = "shared" in atoms
            inline_data = self._nodes(node, "data")
            inline_elem = self._nodes(node, "elem")
            if inline_data:
                total = sum(len(s.data_bytes) for d in inline_data
                            for s in d.children[1:] if s.kind == "string")
                ent.minimum = (total + 65535) // 65536
            elif inline_elem:
                ent.inline_elem_funcs = [
                    c.value for e in inline_elem for c in e.children[1:]
                    if c.kind == "atom" and c.value != "func"]
                ent.minimum = len(ent.inline_elem_funcs)
            elif numbers:
                ent.minimum = numbers[0]
                ent.maximum = numbers[1] if len(numbers) > 1 else None
                if len(numbers) > 2:
                    self.error(node.offset, f"malformed {kind} limits")
            elif imp is None:
                self.error(node.offset, f"{kind} without limits")
            if ent.shared and ent.maximum is None:
                self.error(node.offset, "shared memory without maximum (invalid)")
        elif kind == "global":
            mut_nodes = self._nodes(node, "mut")
            ent.mutable = bool(mut_nodes)
            if imp is None and not self._global_init_items(node):
                self.error(node.offset, "defined global without initializer")
        bucket = {"memory": self.memories, "table": self.tables,
                  "global": self.globals}[kind]
        ent.index = len(bucket)
        bucket.append(ent)
        return ent

    def _global_init_items(self, node: _WatNode) -> List[_WatNode]:
        items, seen_type = [], False
        children = list(node.children[1:])
        if children and children[0].kind == "atom" \
                and children[0].value.startswith("$"):
            children = children[1:]
        for child in children:
            if child.kind == "list" and child.head in ("export", "import"):
                continue
            if not seen_type and (child.kind == "atom" or child.head in ("mut", "ref")):
                seen_type = True
                continue
            items.append(child)
        return items

    def _field_memory(self, node: _WatNode) -> None:
        self._make_entity("memory", node, None)

    def _field_table(self, node: _WatNode) -> None:
        self._make_entity("table", node, None)

    def _field_global(self, node: _WatNode) -> None:
        ent = self._make_entity("global", node, None)
        # Initializer expressions can hide calls (global.get of an import
        # is the only legal form, but scan anyway for coverage/refs).
        init = self._global_init_items(node)
        if init and ent.import_mod is None:
            instrs, _ = self._parse_instr_seq(init, 0, ())
            for ins in self._flatten(instrs):
                self._check_instr_refs(ins, None)

    def _field_import(self, node: _WatNode) -> None:
        if len(node.children) != 4 or node.children[1].kind != "string" \
                or node.children[2].kind != "string" \
                or node.children[3].kind != "list":
            self.error(node.offset, "malformed (import \"mod\" \"name\" (...))")
            return
        imp = (node.children[1].value, node.children[2].value)
        inner = node.children[3]
        if inner.head == "func":
            self._make_func(inner, imp)
        elif inner.head in ("memory", "table", "global"):
            self._make_entity(inner.head, inner, imp)
        elif inner.head == "tag":
            self._field_tag(inner)
        else:
            self.error(inner.offset, f"unrecognized import kind '({inner.head} ...)'")

    def _field_export(self, node: _WatNode) -> None:
        if len(node.children) != 3 or node.children[1].kind != "string" \
                or node.children[2].kind != "list" \
                or node.children[2].head not in ("func", "memory", "table", "global", "tag") \
                or len(node.children[2].children) != 2:
            self.error(node.offset, "malformed (export \"name\" (kind ref))")
            return
        self.exports.append((node.children[1].value, node.children[2].head,
                             node.children[2].children[1].value, node.offset))

    def _field_start(self, node: _WatNode) -> None:
        if len(node.children) != 2 or node.children[1].kind != "atom":
            self.error(node.offset, "malformed (start ref)")
            return
        if self.start_ref is not None:
            self.error(node.offset, "duplicate (start ...) section")
        self.start_ref = (node.children[1].value, node.offset)

    @staticmethod
    def _const_offset(items: List[_WatNode]) -> Optional[int]:
        """Constant offset from (offset (i32.const N)) / (i32.const N)."""
        for item in items:
            node = item
            if node.kind == "list" and node.head == "offset" and len(node.children) > 1:
                node = node.children[1]
            if node.kind == "list" and node.head in ("i32.const", "i64.const") \
                    and len(node.children) > 1:
                return _wat_int(node.children[1].value)
        return None

    def _field_elem(self, node: _WatNode) -> None:
        self.elem_ids.append(self._ident(node))
        atoms = [c.value for c in self._atoms(node) if not c.value.startswith("$")]
        table_ref, offset_items, func_refs = None, [], []
        for child in self._nodes(node):
            if child.head == "table" and len(child.children) > 1:
                table_ref = child.children[1].value
            elif child.head == "offset" or child.head in ("i32.const", "i64.const", "global.get"):
                offset_items.append(child)
            elif child.head == "item":
                for sub in child.children[1:]:
                    if sub.kind == "list" and sub.head == "ref.func" \
                            and len(sub.children) > 1:
                        func_refs.append(sub.children[1].value)
        raw_atoms = [c.value for c in self._atoms(node)]
        if self._ident(node) is not None and raw_atoms:
            raw_atoms = raw_atoms[1:]  # elem identifier, not a func ref
        func_refs += [a for a in raw_atoms
                      if a not in ("passive", "declare", "func", "funcref", "externref")]
        active = bool(offset_items)
        self.elems.append({
            "offset": node.offset, "active": active, "table_ref": table_ref,
            "const_offset": self._const_offset(offset_items),
            "func_refs": func_refs,
            "declare": "declare" in atoms,
        })

    def _field_data(self, node: _WatNode) -> None:
        self.data_ids.append(self._ident(node))
        memory_ref, offset_items, total = None, [], 0
        for child in node.children[1:]:
            if child.kind == "string":
                total += len(child.data_bytes)
            elif child.kind == "list" and child.head == "memory" \
                    and len(child.children) > 1:
                memory_ref = child.children[1].value
            elif child.kind == "list":
                offset_items.append(child)
        self.datas.append({
            "offset": node.offset, "active": bool(offset_items),
            "memory_ref": memory_ref,
            "const_offset": self._const_offset(offset_items),
            "byte_len": total,
        })

    # -- instruction parsing --------------------------------------------------
    def _parse_instr_seq(self, items: List[_WatNode], pos: int,
                         terminators: Tuple[str, ...]):
        instrs: List[_WatInstr] = []
        while pos < len(items):
            item = items[pos]
            if item.kind == "atom" and item.value in terminators:
                break
            if item.kind == "list":
                if item.head in ("param", "result", "local", "type"):
                    pos += 1
                    continue
                instr, pos = self._parse_folded(item), pos + 1
                instrs.append(instr)
                continue
            if item.kind != "atom":
                self.instr_total += 1
                instrs.append(_WatInstr("?", item.offset, unknown=True))
                pos += 1
                continue
            op = item.value
            pos += 1
            if op in ("block", "loop", "if", "try"):
                instr, pos = self._parse_plain_block(op, item, items, pos)
                instrs.append(instr)
                continue
            instr = _WatInstr(op, item.offset, unknown=not _wat_known_op(op))
            self.instr_total += 1
            if not instr.unknown:
                self.instr_known += 1
            pos = self._consume_plain_operands(instr, items, pos)
            instrs.append(instr)
        return instrs, pos

    def _consume_plain_operands(self, instr: _WatInstr,
                                items: List[_WatNode], pos: int) -> int:
        op = instr.op

        def next_atom() -> Optional[str]:
            nonlocal pos
            if pos < len(items) and items[pos].kind == "atom":
                value = items[pos].value
                pos += 1
                return value
            return None

        def peek_atom() -> Optional[str]:
            if pos < len(items) and items[pos].kind == "atom":
                return items[pos].value
            return None

        if op in _WAT_PLAIN_ONE_OPERAND or op == "ref.null" \
                or op in ("i32.const", "i64.const", "f32.const", "f64.const"):
            value = next_atom()
            if value is not None:
                instr.operands.append(value)
        elif op in _WAT_PLAIN_OPT_OPERAND:
            value = peek_atom()
            if value is not None and (value.startswith("$") or _wat_int(value) is not None):
                instr.operands.append(next_atom())
        elif op == "br_table":
            while True:
                value = peek_atom()
                if value is None or not (value.startswith("$") or _wat_int(value) is not None):
                    break
                instr.operands.append(next_atom())
        elif op in ("call_indirect", "return_call_indirect"):
            value = peek_atom()
            if value is not None and (value.startswith("$") or _wat_int(value) is not None):
                instr.operands.append(next_atom())  # table index
            while pos < len(items) and items[pos].kind == "list" \
                    and items[pos].head in ("type", "param", "result"):
                node = items[pos]
                pos += 1
                if node.head == "type" and len(node.children) > 1:
                    instr.type_ref = node.children[1].value
                elif node.head == "result":
                    instr.result_count = (instr.result_count or 0) + sum(
                        1 for c in node.children[1:] if c.kind == "atom")
        elif op == "select":
            if pos < len(items) and items[pos].kind == "list" \
                    and items[pos].head == "result":
                pos += 1
        elif op in ("memory.init", "table.init"):
            value = next_atom()
            if value is not None:
                instr.operands.append(value)
            value = peek_atom()
            if value is not None and (value.startswith("$") or _wat_int(value) is not None):
                instr.operands.append(next_atom())
        elif op in ("memory.copy", "table.copy"):
            for _ in range(2):
                value = peek_atom()
                if value is not None and (value.startswith("$") or _wat_int(value) is not None):
                    instr.operands.append(next_atom())
        elif op == "v128.const":
            while True:
                value = peek_atom()
                if value is None or not re.fullmatch(
                        r"(i8x16|i16x8|i32x4|i64x2|f32x4|f64x2|[+-]?[0-9][0-9a-fA-Fx._eEpP+-]*)",
                        value):
                    break
                instr.operands.append(next_atom())
        elif re.search(r"\.(load|store)", op) or ".atomic." in op:
            while True:
                value = peek_atom()
                if value is None or not re.match(r"(align|offset)=", value):
                    break
                instr.operands.append(next_atom())
        return pos

    def _block_header(self, items: List[_WatNode], pos: int, instr: _WatInstr) -> int:
        if pos < len(items) and items[pos].kind == "atom" \
                and items[pos].value.startswith("$"):
            instr.label = items[pos].value
            pos += 1
        while pos < len(items) and items[pos].kind == "list" \
                and items[pos].head in ("type", "param", "result"):
            node = items[pos]
            if node.head == "type" and len(node.children) > 1:
                instr.type_ref = node.children[1].value
            pos += 1
        return pos

    def _parse_plain_block(self, op: str, item: _WatNode,
                           items: List[_WatNode], pos: int):
        instr = _WatInstr(op, item.offset)
        self.instr_total += 1
        self.instr_known += 1
        pos = self._block_header(items, pos, instr)
        terms = ("else", "end") if op == "if" else \
            ("catch", "catch_all", "delegate", "end") if op == "try" else ("end",)
        instr.body, pos = self._parse_instr_seq(items, pos, terms)
        while pos < len(items) and items[pos].kind == "atom" \
                and items[pos].value in ("else", "catch", "catch_all"):
            marker = items[pos].value
            pos += 1
            if marker == "catch" and pos < len(items) and items[pos].kind == "atom":
                pos += 1  # tag reference
            branch, pos = self._parse_instr_seq(items, pos, terms)
            instr.else_body.extend(branch)
        if pos < len(items) and items[pos].kind == "atom" \
                and items[pos].value == "delegate":
            pos += 1
            if pos < len(items) and items[pos].kind == "atom":
                pos += 1
        if pos < len(items) and items[pos].kind == "atom" \
                and items[pos].value == "end":
            pos += 1
            if pos < len(items) and items[pos].kind == "atom" \
                    and items[pos].value.startswith("$"):
                pos += 1  # optional end label
        else:
            self.error(item.offset, f"plain '{op}' without matching 'end'")
        return instr, pos

    def _parse_folded(self, node: _WatNode) -> _WatInstr:
        op = node.head or "?"
        instr = _WatInstr(op, node.offset, unknown=not _wat_known_op(op))
        self.instr_total += 1
        if not instr.unknown:
            self.instr_known += 1
        items = node.children[1:]
        if op in ("block", "loop", "if", "try"):
            pos = self._block_header(items, 0, instr)
            rest = items[pos:]
            if op == "if":
                cond_items = []
                for child in rest:
                    if child.kind == "list" and child.head in ("then", "else"):
                        branch, _ = self._parse_instr_seq(child.children[1:], 0, ())
                        if child.head == "then":
                            instr.body = branch
                        else:
                            instr.else_body = branch
                    else:
                        cond_items.append(child)
                instr.children, _ = self._parse_instr_seq(cond_items, 0, ())
            elif op == "try":
                for child in rest:
                    if child.kind == "list" and child.head == "do":
                        instr.body, _ = self._parse_instr_seq(child.children[1:], 0, ())
                    elif child.kind == "list" and child.head in ("catch", "catch_all"):
                        items = child.children[1:]
                        if child.head == "catch" and items \
                                and items[0].kind == "atom":
                            items = items[1:]  # tag reference
                        branch, _ = self._parse_instr_seq(items, 0, ())
                        instr.else_body.extend(branch)
                    elif child.kind == "list" and child.head == "delegate":
                        continue
                    else:
                        branch, _ = self._parse_instr_seq([child], 0, ())
                        instr.body.extend(branch)
            else:
                instr.body, _ = self._parse_instr_seq(rest, 0, ())
            return instr
        for child in items:
            if child.kind == "atom":
                instr.operands.append(child.value)
            elif child.kind == "list" and child.head in ("type", "param", "result"):
                if child.head == "type" and len(child.children) > 1:
                    instr.type_ref = child.children[1].value
                elif child.head == "result":
                    instr.result_count = (instr.result_count or 0) + sum(
                        1 for c in child.children[1:] if c.kind == "atom")
            elif child.kind == "list":
                instr.children.append(self._parse_folded(child))
            # string children (should not occur in instructions) ignored
        return instr

    @classmethod
    def _flatten(cls, instrs: List[_WatInstr]) -> List[_WatInstr]:
        out: List[_WatInstr] = []
        for ins in instrs:
            out.extend(cls._flatten(ins.children))
            out.append(ins)
            out.extend(cls._flatten(ins.body))
            out.extend(cls._flatten(ins.else_body))
        return out

    # -- resolution -----------------------------------------------------------
    def _index_map(self, entities, kind: str) -> Dict[str, Any]:
        mapping: Dict[str, Any] = {}
        for ent in entities:
            ident = ent.ident if not isinstance(ent, tuple) else ent[0]
            if ident:
                if ident in mapping:
                    self.error(ent.offset if not isinstance(ent, tuple) else 0,
                               f"duplicate {kind} id '{ident}'")
                mapping[ident] = ent
        return mapping

    def resolve(self, ref: str, kind: str):
        bucket = {"func": self.funcs, "memory": self.memories,
                  "table": self.tables, "global": self.globals}.get(kind)
        if bucket is None:
            return None
        if ref.startswith("$"):
            for ent in bucket:
                if ent.ident == ref:
                    return ent
            return None
        idx = _wat_int(ref)
        if idx is not None and 0 <= idx < len(bucket):
            return bucket[idx]
        return None

    def _resolve_type(self, ref: Optional[str]):
        if ref is None:
            return None
        if ref.startswith("$"):
            for ident, params, results in self.types:
                if ident == ref:
                    return params, results
            return None
        idx = _wat_int(ref)
        if idx is not None and 0 <= idx < len(self.types):
            _i, params, results = self.types[idx]
            return params, results
        return None

    def _check_ref(self, ref: str, kind: str, offset: int, what: str):
        ent = self.resolve(ref, kind)
        if ent is None:
            self.error(offset, f"{what} references undefined {kind} '{ref}'")
        return ent

    def _check_instr_refs(self, ins: _WatInstr, fn: Optional[_WatFunc]) -> None:
        if ins.op in ("call", "return_call", "ref.func") and ins.operands:
            self._check_ref(ins.operands[0], "func", ins.offset, ins.op)
        elif ins.op in ("global.get", "global.set") and ins.operands:
            self._check_ref(ins.operands[0], "global", ins.offset, ins.op)
        elif ins.op in ("memory.grow", "memory.size", "memory.fill") and ins.operands:
            self._check_ref(ins.operands[0], "memory", ins.offset, ins.op)
        elif ins.op in ("table.get", "table.set", "table.size",
                        "table.grow", "table.fill") and ins.operands:
            self._check_ref(ins.operands[0], "table", ins.offset, ins.op)
        elif ins.op in ("call_indirect", "return_call_indirect"):
            if ins.operands:
                self._check_ref(ins.operands[0], "table", ins.offset, ins.op)
            if ins.type_ref and self._resolve_type(ins.type_ref) is None:
                self.error(ins.offset, f"{ins.op} references undefined type '{ins.type_ref}'")
        if ins.type_ref and ins.op in ("block", "loop", "if", "try") \
                and self._resolve_type(ins.type_ref) is None:
            self.error(ins.offset, f"{ins.op} references undefined type '{ins.type_ref}'")

    def _resolve(self) -> None:
        for entities, kind in ((self.funcs, "func"), (self.memories, "memory"),
                               (self.tables, "table"), (self.globals, "global")):
            self._index_map(entities, kind)
        seen_types: Set[str] = set()
        for ident, _p, _r in self.types:
            if ident:
                if ident in seen_types:
                    self.error(0, f"duplicate type id '{ident}'")
                seen_types.add(ident)
        # Function signatures via type references.
        for fn in self.funcs:
            if fn.type_ref:
                resolved = self._resolve_type(fn.type_ref)
                if resolved is None:
                    self.error(fn.offset, f"function references undefined type '{fn.type_ref}'")
                else:
                    if fn.params is None:
                        fn.params = resolved[0]
                    if fn.results is None:
                        fn.results = resolved[1]
        # Exports: attach + duplicate-name check.
        seen_exports: Set[str] = set()
        all_entities = list(self.funcs) + list(self.memories) \
            + list(self.tables) + list(self.globals)
        for ent in all_entities:
            for name in ent.exports:
                if name in seen_exports:
                    self.error(ent.offset, f"duplicate export name '{name}'")
                seen_exports.add(name)
        for name, kind, ref, offset in self.exports:
            if name in seen_exports:
                self.error(offset, f"duplicate export name '{name}'")
            seen_exports.add(name)
            ent = self._check_ref(ref, kind, offset, f"export '{name}'") \
                if kind != "tag" else None
            if ent is not None and name not in ent.exports:
                ent.exports.append(name)
        if self.start_ref:
            ref, offset = self.start_ref
            fn = self._check_ref(ref, "func", offset, "start")
            if fn is not None and (fn.params or fn.results):
                self.error(offset, "start function must have type [] -> []")
        for elem in self.elems:
            if elem["active"]:
                self._check_ref(elem["table_ref"] or "0", "table",
                                elem["offset"], "elem segment")
            for ref in elem["func_refs"]:
                self._check_ref(ref, "func", elem["offset"], "elem segment")
        for table in self.tables:
            for ref in table.inline_elem_funcs:
                self._check_ref(ref, "func", table.offset, "inline elem")
        for data in self.datas:
            if data["active"]:
                self._check_ref(data["memory_ref"] or "0", "memory",
                                data["offset"], "data segment")
        # Function bodies.
        for fn in self.funcs:
            if fn.import_mod is not None:
                continue
            fn.instrs, _ = self._parse_instr_seq(fn.body_items, 0, ())
            fn.flat = self._flatten(fn.instrs)
            for ins in fn.flat:
                self._check_instr_refs(ins, fn)
        self._compute_call_graph()

    def _callee(self, ins: _WatInstr) -> Optional[_WatFunc]:
        if ins.op in ("call", "return_call") and ins.operands:
            return self.resolve(ins.operands[0], "func")
        return None

    def _instr_is_external(self, ins: _WatInstr) -> bool:
        if ins.op in ("call_indirect", "return_call_indirect", "call_ref",
                      "return_call_ref"):
            return True
        callee = self._callee(ins)
        return bool(callee and (callee.import_mod is not None or callee.calls_external))

    # Known nusa.* host calls that cannot call back into the contract
    # (reads and host-side storage writes); value-moving or unknown
    # imports can, so only those create a CEI/reentrancy shape.
    _CEI_SAFE_IMPORTS = {
        "input_len", "input_read", "caller_len", "caller_read",
        "storage_len", "storage_get",
        "storage_set", "storage_delete", "balance", "loan_amount",
        "fee_amount", "repay_amount", "callback_data_len", "callback_data",
    }

    def _instr_is_cei_external(self, ins: _WatInstr) -> bool:
        if ins.op in ("call_indirect", "return_call_indirect", "call_ref",
                      "return_call_ref"):
            return True
        callee = self._callee(ins)
        if callee is None:
            return False
        if callee.import_mod is not None:
            if callee.import_mod == "nusa" \
                    and callee.import_name in self._CEI_SAFE_IMPORTS:
                return False
            if _WAT_AUTH_RE.search(_wat_norm_name(callee.import_name or "")):
                return False  # an access check, not a value transfer
            return True
        return callee.cei_external

    def _instr_mutates(self, ins: _WatInstr) -> bool:
        if _wat_is_mutation_op(ins.op):
            return True
        callee = self._callee(ins)
        return bool(callee and callee.import_name in _WAT_MUTATING_IMPORTS)

    def _compute_call_graph(self) -> None:
        changed = True
        while changed:
            changed = False
            for fn in self.funcs:
                if fn.import_mod is not None:
                    continue
                external = any(self._instr_is_external(i) for i in fn.flat)
                cei = any(self._instr_is_cei_external(i) for i in fn.flat)
                mutates = any(self._instr_mutates(i) or
                              (self._callee(i) is not None
                               and self._callee(i).mutates
                               and self._callee(i).import_mod is None)
                              for i in fn.flat)
                if external != fn.calls_external or mutates != fn.mutates \
                        or cei != fn.cei_external:
                    fn.calls_external, fn.mutates = external, mutates
                    fn.cei_external = cei
                    changed = True

    def coverage(self) -> float:
        parts = []
        if self.fields_total:
            parts.append(self.fields_known / self.fields_total)
        if self.instr_total:
            parts.append(self.instr_known / self.instr_total)
        if not parts:
            return 0.5
        return sum(parts) / len(parts)


class AIContractAuditor:
    """Heuristic static auditor over contract source text (see rule notes)."""

    def __init__(self) -> None:
        # Kept for backward compatibility; no longer the analysis itself.
        self.rug_pull_patterns = [
            r"selfdestruct",
            r"onlyOwner.*transfer",
            r"_mint.*owner",
        ]

    # -- public API ---------------------------------------------------------
    def audit_contract(self, contract_code: str, address: str) -> AuditResult:
        if not isinstance(contract_code, str) or len(contract_code) > MAX_CONTRACT_CODE_CHARS:
            model = _SourceModel("")
            findings = [self._finding(model, "NUSA000", "Unsupported source type or size", "info", 0)]
            return self._result(address, findings, 10.0, "unknown", analyzed=False)
        code = contract_code
        if self._looks_like_wat(code):
            findings, confidence, analyzed = self._audit_wat(code)
            limited = not analyzed or any(f.rule_id == "NUSA113" for f in findings)
            return self._result(address, findings, confidence, "wat",
                                analyzed=analyzed, coverage_limited=limited)
        model = _SourceModel(code)
        has_body = any(f.body_start != -1 for f in model.functions)
        if not model.contracts and not has_body:
            findings = [self._finding(model, "NUSA000", "No analyzable contract source", "info", 0)]
            return self._result(address, findings, 10.0, "unknown", analyzed=False)
        findings = self._run_rules(model)
        # Keep detected risks even when parsing is incomplete. Never call
        # malformed or declarations-only source safe just because rules
        # did not happen to match. This is not a compiler or semantic proof.
        if model.structural_errors or not has_body:
            for offset, reason in model.structural_errors[:5]:
                findings.append(self._finding(model, "NUSA000",
                    f"Solidity source not fully analyzable: {reason}", "medium", offset))
            if not has_body:
                findings.append(self._finding(model, "NUSA000",
                    "No executable function body to analyze", "info", 0))
            return self._result(address, findings, 15.0, "solidity", analyzed=False)
        confidence = 75.0
        if model.pragma:
            confidence += 5.0
        if not model.contracts:
            confidence -= 15.0  # bare snippet: state/inheritance unknown
        if model.assembly_spans:
            confidence -= 10.0  # only a small subset of assembly is inspected
            findings.append(self._finding(model, "NUSA014",
                "Inline assembly coverage is partial", "info", model.assembly_spans[0][0]))
        return self._result(address, findings, max(10.0, confidence), "solidity",
                            analyzed=True, coverage_limited=not model.contracts or bool(model.assembly_spans))

    def _result(self, address, findings, confidence, language, analyzed,
                coverage_limited=False) -> AuditResult:
        findings = sorted(findings, key=lambda f: (-_SEVERITY_WEIGHT[f.severity], f.line, f.rule_id))
        per_rule: Dict[str, float] = {}
        for f in findings:
            per_rule[f.rule_id] = min(50.0, per_rule.get(f.rule_id, 0.0) + _SEVERITY_WEIGHT[f.severity])
        risk = min(100.0, sum(per_rule.values()))
        has_serious = any(f.severity in ("critical", "high") for f in findings)
        coverage_limited = coverage_limited or not analyzed
        is_safe = analyzed and not coverage_limited and not has_serious and risk < 30.0
        vulnerabilities = [
            f"[{f.rule_id}][{f.severity}] line {f.line}: {f.title} — {f.evidence}"
            for f in findings if f.severity != "info"
        ]
        recommendations: List[str] = []
        for f in findings:
            rec = f.recommendation or _RULE_RECOMMENDATIONS.get(f.rule_id, "")
            if rec and rec not in recommendations:
                recommendations.append(rec)
        if coverage_limited:
            recommendations.append("Source coverage is limited or unavailable; do not treat this as a safety result.")
        if not findings:
            recommendations.append("No issues found by static heuristics.")
        recommendations.append("Static heuristics are not a proof of safety; get an independent audit before handling real value.")
        return AuditResult(
            contract_address=address,
            risk_score=risk,
            vulnerabilities=vulnerabilities,
            is_safe=is_safe,
            recommendations=recommendations,
            confidence=confidence,
            findings=findings,
            language=language,
            analyzed=analyzed,
            coverage_limited=coverage_limited,
        )

    def _finding(self, model, rule_id, title, severity, offset, function=None) -> Finding:
        return Finding(
            rule_id=rule_id, title=title, severity=severity,
            line=model.line_of(offset), evidence=model.evidence(offset),
            function=function,
            recommendation=_RULE_RECOMMENDATIONS.get(rule_id, ""),
        )

    # -- WAT ----------------------------------------------------------------
    @staticmethod
    def _looks_like_wat(code: str) -> bool:
        # Only a leading (module ...) after WAT comments counts; a Solidity
        # file merely mentioning "(module" in a comment/string is Solidity.
        i, n = 0, len(code)
        while i < n:
            if code[i] in " \t\r\n\x0c":
                i += 1
            elif code.startswith(";;", i):
                j = code.find("\n", i)
                i = n if j == -1 else j
            elif code.startswith("(;", i):
                depth, j = 1, i + 2
                while j < n and depth:
                    if code.startswith("(;", j):
                        depth += 1
                        j += 2
                    elif code.startswith(";)", j):
                        depth -= 1
                        j += 2
                    else:
                        j += 1
                if depth:
                    return True  # unterminated comment: WAT route fails closed
                i = j
            else:
                break
        return bool(re.match(r"\(\s*module(?=[\s()$]|$)", code[i:]))

    def _audit_wat(self, code: str) -> Tuple[List[Finding], float, bool]:
        model = _SourceModel(code)
        module = _WatModule(code)
        findings: List[Finding] = []

        def add(rule_id, title, severity, offset, function=None):
            findings.append(self._finding(model, rule_id, title, severity,
                                          offset, function))

        # NUSA101: unbounded / oversized memory (defined, imported, inline data).
        for mem in module.memories:
            where = "imported memory" if mem.import_mod else "memory"
            if mem.maximum is None:
                add("NUSA101", f"WASM {where} has no declared maximum"
                    + (" (shared)" if mem.shared else ""), "low", mem.offset)
            elif mem.maximum > 1024:
                add("NUSA101",
                    f"WASM {where} maximum is {mem.maximum} pages "
                    f"({mem.maximum * 64} KiB) — very large declared bound",
                    "low", mem.offset)
        # NUSA102: exported globals (inline or separate export, by id/index).
        for glob in module.globals:
            for name in glob.exports:
                if glob.mutable:
                    add("NUSA102",
                        f"Mutable global exported as '{name}' (host can rewrite state)",
                        "medium", glob.offset)
                else:
                    add("NUSA102",
                        f"Global exported as '{name}' (check mutability)",
                        "low", glob.offset)
        # NUSA108: exported tables (host can read/replace dispatch targets).
        exported_tables = [t for t in module.tables if t.exports]
        has_indirect = any(ins.op in ("call_indirect", "return_call_indirect")
                           for fn in module.funcs for ins in fn.flat)
        for table in exported_tables:
            add("NUSA108",
                f"Table exported as '{table.exports[0]}'"
                + (" and used by call_indirect (host-mutable dispatch)"
                   if has_indirect else " (host can inspect/replace entries)"),
                "medium" if has_indirect else "low", table.offset)
        # NUSA103: imports outside the nusa.* host allowlist / wrong signature.
        memory_exported = any("memory" in m.exports for m in module.memories)
        for fn in module.funcs:
            if fn.import_mod is None:
                continue
            name = fn.import_name or ""
            sensitive = bool(_WAT_SENSITIVE_RE.match(_wat_norm_name(name)))
            if fn.import_mod != "nusa":
                add("NUSA103",
                    f"Import {fn.import_mod}.{name} is outside the nusa.* host "
                    "allowlist (unknown host capability; deploy validation rejects it)",
                    "high" if sensitive else "medium", fn.offset)
            elif name not in _WAT_KNOWN_IMPORTS:
                add("NUSA103",
                    f"Import nusa.{name} is not a known ZaraX host function "
                    "(deploy validation rejects it)",
                    "high" if sensitive else "medium", fn.offset)
            else:
                want_params, want_results = _WAT_KNOWN_IMPORTS[name]
                if fn.params is not None and fn.results is not None and (
                        list(fn.params) != want_params
                        or list(fn.results) != want_results):
                    add("NUSA103",
                        f"Import nusa.{name} signature "
                        f"({', '.join(fn.params)}) -> ({', '.join(fn.results)}) "
                        f"does not match host signature "
                        f"({', '.join(want_params)}) -> ({', '.join(want_results)})",
                        "medium", fn.offset)
                if name in _WAT_MEMORY_IMPORTS and not memory_exported:
                    add("NUSA112",
                        f"Import nusa.{name} requires an exported \"memory\", "
                        "but the module exports none under that name",
                        "medium", fn.offset)
        for ent in list(module.memories) + list(module.tables) + list(module.globals):
            if ent.import_mod is not None:
                add("NUSA103",
                    f"Imported {ent.kind} {ent.import_mod}.{ent.import_name} is "
                    "host-controlled state the ZaraX host does not provide",
                    "medium", ent.offset)
        # Functions reachable from outside: exports, plus elem entries of an
        # exported table (host can fetch and call them).
        reachable: Dict[int, str] = {}
        for fn in module.funcs:
            if fn.exports:
                reachable[fn.index] = fn.exports[0]
        for elem in module.elems:
            table = module.resolve(elem["table_ref"] or "0", "table") \
                if elem["active"] else None
            if table is not None and table.exports:
                for ref in elem["func_refs"]:
                    fn = module.resolve(ref, "func")
                    if fn is not None:
                        reachable.setdefault(fn.index, fn.display)
        for table in exported_tables:
            for ref in table.inline_elem_funcs:
                fn = module.resolve(ref, "func")
                if fn is not None:
                    reachable.setdefault(fn.index, fn.display)
        # NUSA104: sensitive exported function mutating state with no visible
        # access-control check before the first mutation.
        for fn in module.funcs:
            if fn.import_mod is not None or fn.index not in reachable:
                continue
            names = [reachable[fn.index]] + ([fn.ident] if fn.ident else [])
            sensitive_name = next(
                (nm for nm in names
                 if _wat_norm_name(nm) not in _WAT_ENTRYPOINTS
                 and _WAT_SENSITIVE_RE.match(_wat_norm_name(nm))), None)
            if sensitive_name is None or not fn.mutates:
                continue
            auth_before_mutation = False
            for pos, ins in enumerate(fn.flat):
                callee = module._callee(ins)
                callee_names = []
                if callee is not None:
                    callee_names = [callee.import_name or "", callee.ident or ""] \
                        + callee.exports
                if any(_WAT_AUTH_RE.search(_wat_norm_name(cn))
                       for cn in callee_names if cn):
                    dropped = pos + 1 < len(fn.flat) \
                        and fn.flat[pos + 1].op == "drop"
                    if not dropped:
                        auth_before_mutation = True
                    break
                if module._instr_mutates(ins) or (
                        callee is not None and callee.mutates
                        and callee.import_mod is None):
                    break
            if not auth_before_mutation:
                add("NUSA104",
                    f"Exported '{sensitive_name}' mutates state with no visible "
                    "access-control check (no caller/owner check before mutation)",
                    "high", fn.offset, fn.display)
        # Per-function instruction rules.
        for fn in module.funcs:
            if fn.import_mod is not None:
                continue
            self._wat_rule_cei(module, fn, add)
            self._wat_rule_unchecked(module, fn, add)
            self._wat_rule_indirect(module, fn, add, exported_tables)
            self._wat_rule_loops(fn, add)
        # NUSA109: start section side effects at instantiation.
        if module.start_ref:
            ref, offset = module.start_ref
            fn = module.resolve(ref, "func")
            if fn is not None:
                if fn.calls_external and fn.mutates:
                    severity, why = "high", "calls host imports and mutates state"
                elif fn.calls_external or fn.mutates:
                    severity, why = "medium", \
                        "calls host imports" if fn.calls_external else "mutates state"
                else:
                    severity, why = "low", "runs at instantiation"
                add("NUSA109", f"Start function '{fn.display}' {why} "
                    "(side effects at deploy/instantiation time)",
                    severity, offset, fn.display)
        # NUSA111: active segments that trap at instantiation.
        for data in module.datas:
            if not data["active"] or data["const_offset"] is None:
                continue
            mem = module.resolve(data["memory_ref"] or "0", "memory")
            if mem is not None and mem.minimum is not None and \
                    data["const_offset"] + data["byte_len"] > mem.minimum * 65536:
                add("NUSA111",
                    f"Active data segment ({data['byte_len']} bytes at "
                    f"{data['const_offset']}) exceeds declared memory "
                    f"({mem.minimum} pages) — instantiation traps",
                    "low", data["offset"])
        for elem in module.elems:
            if not elem["active"] or elem["const_offset"] is None:
                continue
            table = module.resolve(elem["table_ref"] or "0", "table")
            if table is not None and table.minimum is not None and \
                    elem["const_offset"] + len(elem["func_refs"]) > table.minimum:
                add("NUSA111",
                    f"Active elem segment ({len(elem['func_refs'])} entries at "
                    f"{elem['const_offset']}) exceeds declared table size "
                    f"({table.minimum}) — instantiation traps",
                    "low", elem["offset"])
        # NUSA113: recognized but only partially modeled constructs.
        for offset, note in module.partial:
            add("NUSA113", f"Partial WAT coverage: {note}", "info", offset)
        unknown_ops = [ins for fn in module.funcs for ins in fn.flat if ins.unknown]
        for ins in unknown_ops[:5]:
            add("NUSA113",
                f"Unrecognized instruction '{ins.op}' not analyzed "
                "(coverage reduced)", "low", ins.offset)
        # Fail closed on anything structurally unintelligible.
        analyzed = not module.errors
        for offset, message in module.errors:
            add("NUSA000", f"WAT not fully analyzable: {message}", "medium", offset)
        if not analyzed:
            return findings, 10.0, False
        confidence = 20.0 + 50.0 * module.coverage()
        if not any(fn.import_mod is None for fn in module.funcs):
            add("NUSA113", "No local executable function to analyze", "info", 0)
            confidence = min(confidence, 45.0)  # declarations only, no bodies
        if module.partial:
            confidence -= 5.0
        return findings, round(max(10.0, min(70.0, confidence)), 1), True

    @staticmethod
    def _wat_rule_cei(module: _WatModule, fn: _WatFunc, add) -> None:
        """NUSA105: state write after an external/host/indirect call."""
        external_at: Optional[Tuple[int, _WatInstr]] = None
        for pos, ins in enumerate(fn.flat):
            if external_at is not None and module._instr_mutates(ins):
                call_pos, call_ins = external_at
                callee = module._callee(call_ins)
                value_call = bool(callee and callee.import_name in _WAT_VALUE_IMPORTS)
                add("NUSA105",
                    f"State write ({ins.op}) after external call "
                    f"({call_ins.op}) — checks-effects-interactions / "
                    "reentrancy shape",
                    "high" if value_call else "medium",
                    ins.offset, fn.display)
                return
            if module._instr_is_cei_external(ins):
                external_at = (pos, ins)

    @staticmethod
    def _wat_rule_unchecked(module: _WatModule, fn: _WatFunc, add) -> None:
        """NUSA106: call/memory.grow result immediately dropped."""
        for pos, ins in enumerate(fn.flat[:-1]):
            if fn.flat[pos + 1].op != "drop":
                continue
            if ins.op == "memory.grow":
                add("NUSA106",
                    "memory.grow result dropped (failure returns -1 and is "
                    "not checked)", "medium", ins.offset, fn.display)
                continue
            if ins.op not in ("call", "return_call", "call_indirect",
                              "return_call_indirect", "call_ref"):
                continue
            callee = module._callee(ins)
            if callee is not None:
                results = callee.results
                label = callee.display
                serious = callee.import_name in (
                    _WAT_MUTATING_IMPORTS | _WAT_VALUE_IMPORTS)
            else:
                results = ["?"] * ins.result_count if ins.result_count else None
                if results is None and ins.type_ref:
                    resolved = module._resolve_type(ins.type_ref)
                    results = resolved[1] if resolved else None
                label = ins.op
                serious = False
            if results:
                add("NUSA106",
                    f"Return value of {label} dropped without being checked",
                    "medium" if serious else "low", ins.offset, fn.display)

    @staticmethod
    def _wat_rule_indirect(module: _WatModule, fn: _WatFunc, add,
                           exported_tables: List[_WatEntity]) -> None:
        """NUSA107: indirect dispatch through table / funcref."""
        for ins in fn.flat:
            if ins.op in ("call_indirect", "return_call_indirect"):
                table = module.resolve(ins.operands[0], "table") \
                    if ins.operands else (module.tables[0] if module.tables else None)
                exposed = table is not None and (
                    bool(table.exports) or table.import_mod is not None)
                add("NUSA107",
                    "call_indirect dispatch"
                    + (" through an exported/imported table "
                       "(host-mutable target)" if exposed
                       else " (target chosen at runtime from table)"),
                    "medium" if exposed else "low", ins.offset, fn.display)
            elif ins.op in ("call_ref", "return_call_ref"):
                add("NUSA107",
                    "call_ref dispatch through a runtime funcref "
                    "(target not statically known)",
                    "medium", ins.offset, fn.display)

    @classmethod
    def _wat_rule_loops(cls, fn: _WatFunc, add) -> None:
        """NUSA110: loop with unconditional repeat and no effective exit."""
        def const_value(ins: Optional[_WatInstr]) -> Optional[int]:
            if ins is not None and ins.op in ("i32.const", "i64.const") \
                    and ins.operands:
                return _wat_int(ins.operands[0])
            return None

        def walk(instrs, stack):
            for ins in instrs:
                if ins.op in ("block", "loop", "if", "try"):
                    if ins.op == "loop":
                        cls._wat_check_loop(ins, stack, const_value, add, fn)
                    walk(ins.children, stack)
                    walk(ins.body, stack + [(ins.op, ins.label)])
                    walk(ins.else_body, stack + [(ins.op, ins.label)])
                else:
                    walk(ins.children, stack)

        walk(fn.instrs, [])

    @staticmethod
    def _wat_check_loop(loop: _WatInstr, outer_stack, const_value, add,
                        fn: _WatFunc) -> None:
        # Collect descendant branches with their label stack, guard state
        # (inside if/else/catch) and flat position inside the loop body.
        branches = []  # (pos, instr, stack, guarded, prev_instr)
        counter = [0]

        def collect(instrs, stack, guarded):
            prev = None
            for ins in instrs:
                pos = counter[0]
                counter[0] += 1
                if ins.op in ("br", "br_if", "br_table", "return",
                              "unreachable", "throw", "rethrow"):
                    branches.append((pos, ins, list(stack), guarded, prev))
                collect(ins.children, stack, guarded)
                inner_guarded = guarded or ins.op in ("if", "try")
                # try body itself executes unconditionally; only its
                # catch branches are guarded. if branches are guarded.
                collect(ins.body, stack + [(ins.op, ins.label)],
                        guarded or ins.op == "if")
                collect(ins.else_body, stack + [(ins.op, ins.label)], True)
                prev = ins

        collect(loop.body, outer_stack + [("loop", loop.label)], False)

        def target_depth(ins, stack) -> Optional[int]:
            """Label-stack index a branch targets, or None."""
            if not ins.operands:
                return None
            ref = ins.operands[0]
            if ref.startswith("$"):
                for idx in range(len(stack) - 1, -1, -1):
                    if stack[idx][1] == ref:
                        return idx
                return None
            depth = _wat_int(ref)
            if depth is None or depth >= len(stack):
                return None
            return len(stack) - 1 - depth

        loop_depth = len(outer_stack)  # index of this loop in the stack
        repeat_at = None
        exits = []
        for pos, ins, stack, guarded, prev in branches:
            if ins.op in ("return", "unreachable", "throw", "rethrow"):
                if not guarded:
                    exits.append(pos)
                continue
            targets = [target_depth(
                _WatInstr(ins.op, ins.offset, [ref]), stack)
                for ref in ins.operands] if ins.op == "br_table" \
                else [target_depth(ins, stack)]
            cond = const_value(ins.children[-1]) if ins.children else const_value(prev)
            for target in targets:
                if target is None:
                    continue
                if target == loop_depth:
                    # Repeat: unconditional br, or br_if with constant-true.
                    if ins.op == "br" and not guarded:
                        repeat_at = pos if repeat_at is None else min(repeat_at, pos)
                    elif ins.op == "br_if" and cond not in (None, 0) and not guarded:
                        repeat_at = pos if repeat_at is None else min(repeat_at, pos)
                elif target < loop_depth:
                    # Exit: unconditional br, or conditional branch whose
                    # condition is not constant-false.
                    if ins.op == "br" and not guarded:
                        exits.append(pos)
                    elif ins.op in ("br_if", "br_table") and cond != 0:
                        exits.append(pos)
        if repeat_at is not None and not any(pos < repeat_at for pos in exits):
            add("NUSA110",
                "Loop repeats unconditionally with no effective exit "
                "(burns all fuel / DoS shape)",
                "medium", loop.offset, fn.display)

    # -- Solidity-like rules --------------------------------------------------
    def _run_rules(self, model: _SourceModel) -> List[Finding]:
        findings: List[Finding] = []
        findings += self._rule_pragma(model)
        for fn in model.functions:
            if fn.body_start == -1:
                continue
            findings += self._rule_reentrancy(model, fn)
            findings += self._rule_unchecked_return(model, fn)
            findings += self._rule_access_control(model, fn)
            findings += self._rule_tx_origin(model, fn)
            findings += self._rule_delegatecall(model, fn)
            findings += self._rule_selfdestruct(model, fn)
            findings += self._rule_timestamp_randomness(model, fn)
            findings += self._rule_arithmetic(model, fn)
            findings += self._rule_privileged(model, fn)
            findings += self._rule_initializer(model, fn)
            findings += self._rule_zero_address(model, fn)
            findings += self._rule_div_before_mul(model, fn)
        findings += self._rule_assembly(model)
        # Dedupe identical rule+line+function.
        seen, deduped = set(), []
        for f in findings:
            key = (f.rule_id, f.line, f.function)
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        return deduped

    def _pragma_version(self, model) -> Optional[Tuple[int, int]]:
        if not model.pragma:
            return None
        m = re.search(r"(\d+)\.(\d+)", model.pragma)
        return (int(m.group(1)), int(m.group(2))) if m else None

    def _rule_pragma(self, model) -> List[Finding]:
        if not model.pragma:
            return []
        version = self._pragma_version(model)
        floating = bool(re.search(r"[\^~><*]|\|", model.pragma))
        if version and version < (0, 8):
            return [self._finding(model, "NUSA011",
                    f"Outdated compiler pragma '{model.pragma}' (pre-0.8: no checked arithmetic)",
                    "medium", model.pragma_offset)]
        if floating:
            return [self._finding(model, "NUSA011",
                    f"Floating compiler pragma '{model.pragma}'", "low", model.pragma_offset)]
        return []

    def _rule_reentrancy(self, model, fn) -> List[Finding]:
        if re.search(r"\b(view|pure)\b", fn.header):
            return []
        if any(m in ("nonReentrant", "noReentrancy", "reentrancyGuard") for m in fn.modifiers):
            return []
        body = model.body(fn)
        if re.search(r"\b(?:_locked|locked|_status)\b[^;]*\brequire\b|\brequire\s*\([^;]*\b(?:_locked|locked|_status)\b", body):
            return []  # manual reentrancy lock
        writes = model.state_writes(fn)
        if not writes:
            return []
        for offset, kind, _receiver, argc in model.external_calls(fn):
            if kind in ("staticcall", "approve"):
                continue
            if kind == "transfer" and argc != 1:
                severity = "medium"  # ERC20 transfer (callback tokens exist)
            elif kind in ("call", "delegatecall", "safeTransferFrom", "safeMint"):
                severity = "high"
            else:
                severity = "medium"  # send / ether transfer / transferFrom
            later = [w for w in writes if w[0] > offset]
            if later:
                write_off, var = later[0]
                return [self._finding(
                    model, "NUSA001",
                    f"State write to '{var}' after external .{kind}() call "
                    f"(call at line {model.line_of(offset)}) — reentrancy / CEI violation",
                    severity, write_off, fn.name)]
        return []

    def _rule_unchecked_return(self, model, fn) -> List[Finding]:
        findings = []
        body = model.body(fn)
        base = fn.body_start
        for offset, kind, _receiver, argc in model.external_calls(fn):
            # Which calls return a success flag that must be checked?
            if kind in ("call", "delegatecall", "staticcall", "send", "approve"):
                pass
            elif kind == "transferFrom":
                pass
            elif kind == "transfer" and argc == 2:
                pass  # ERC20 transfer returns bool; ether .transfer(x) reverts
            else:
                continue
            rel = offset - base
            stmt_start = max(body.rfind(";", 0, rel), body.rfind("{", 0, rel),
                             body.rfind("}", 0, rel))
            prefix = body[stmt_start + 1 : rel]
            if re.search(r"\b(require|assert|if|while|return)\b", prefix) or "?" in prefix:
                continue
            assign = re.search(r"(?<![=!<>+\-*/%])=(?!=)", prefix)
            if assign:
                lhs = prefix[: assign.start()]
                names = [n for n in re.findall(r"[A-Za-z_]\w*", lhs)
                         if n not in _KEYWORDS and n not in ("bool", "bytes", "memory")]
                stmt_end = body.find(";", rel)
                rest = body[stmt_end:] if stmt_end != -1 else ""
                checked = any(
                    re.search(rf"\b(?:require|assert|if)\s*\((?:[^()]|\([^()]*\))*?\b{n}\b", rest)
                    or re.search(rf"\breturn\b[^;]*\b{n}\b", rest)
                    or re.search(rf"\b{n}\s*\?", rest)
                    for n in names
                )
                if checked:
                    continue
                title = f"Return value of .{kind}() assigned but never checked"
            else:
                title = f"Unchecked return value of .{kind}() call"
            findings.append(self._finding(model, "NUSA002", title, "medium", offset, fn.name))
        return findings

    def _sensitive_reason(self, model, fn) -> Optional[str]:
        """Why this public/external function needs access control, or None."""
        if fn.kind != "function" or fn.visibility in ("internal", "private"):
            return None
        if re.search(r"\b(view|pure)\b", fn.header):
            return None
        body = model.body(fn)
        name = fn.name
        writes = model.state_writes(fn)
        own_balance_debit = bool(re.search(
            r"\b\w+\s*\[\s*msg\.sender\s*\]\s*(?:-=|=(?!=)[^;]*-)", body))
        sends_to_param = any(
            kind in ("call", "send", "transfer") and re.search(rf"\b{p}\b", receiver)
            for _o, kind, receiver, _a in model.external_calls(fn)
            for p in fn.params
        )
        if re.search(r"\bselfdestruct\s*\(|\bsuicide\s*\(", body):
            return "function can selfdestruct the contract"
        mint_burn_exempt = False
        if re.search(r"\b_(?:mint|burn)\s*\(", body):
            mint_to_sender_paid = (
                "payable" in fn.header
                and re.search(r"msg\.value", body)
                and re.search(r"\b_mint\s*\(\s*msg\.sender\b", body)
            )
            burn_own = re.search(r"\b_burn\s*\(\s*msg\.sender\b", body)
            mint_burn_exempt = bool(mint_to_sender_paid or burn_own)
            if not mint_burn_exempt:
                return "function mints/burns tokens"
        if re.search(r"(?<![\w.])(?:owner|_owner|admin|_admin|implementation|_implementation)\s*=(?!=)", body):
            return "function reassigns owner/admin/implementation"
        if _SENSITIVE_NAME_RE.match(name):
            if mint_burn_exempt and name.lower() in ("mint", "burn"):
                return None  # paid mint to sender / burning own tokens
            if name.lower() == "withdraw" and own_balance_debit and not sends_to_param:
                return None  # users withdrawing their own balance
            if name.lower().startswith("set") and writes and all(
                re.search(rf"\b{re.escape(var)}\s*\[\s*msg\.sender\s*\]", body)
                for _off, var in writes
            ):
                return None  # per-user setting, e.g. setName
            return f"sensitive function '{name}'"
        if sends_to_param and not own_balance_debit:
            return "function sends contract value to a caller-supplied address"
        return None

    def _rule_access_control(self, model, fn) -> List[Finding]:
        if any(m in ("initializer", "reinitializer") for m in fn.modifiers):
            return []  # one-time initializer guard is the access control here
        reason = self._sensitive_reason(model, fn)
        if reason and not model.has_access_control(fn):
            return [self._finding(
                model, "NUSA003",
                f"Missing access control: {reason} with no only*/msg.sender check",
                "high", fn.decl_offset, fn.name)]
        return []

    def _rule_tx_origin(self, model, fn) -> List[Finding]:
        findings = []
        body, base = model.body(fn), fn.body_start
        for m in re.finditer(r"\btx\.origin\b", body):
            stmt_start = max(body.rfind(";", 0, m.start()), body.rfind("{", 0, m.start()))
            stmt_end = body.find(";", m.start())
            stmt = body[stmt_start: stmt_end if stmt_end != -1 else len(body)]
            auth = bool(re.search(r"\b(require|assert|if)\b|==|!=", stmt))
            findings.append(self._finding(
                model, "NUSA004",
                "tx.origin used for authorization" if auth else "tx.origin used",
                "high" if auth else "medium", base + m.start(), fn.name))
        return findings

    def _rule_delegatecall(self, model, fn) -> List[Finding]:
        findings = []
        for offset, kind, receiver, _argc in model.external_calls(fn):
            if kind != "delegatecall":
                continue
            recv_ids = re.findall(r"[A-Za-z_]\w*", receiver)
            if any(p in recv_ids for p in fn.params) or "msg." in receiver:
                severity, why = "critical", "to a caller-supplied target"
            elif any(v in model.immutable_vars for v in recv_ids):
                severity, why = "medium", "to an immutable target (proxy pattern; verify upgrade path)"
            else:
                severity, why = "high", "to a mutable/state target"
            findings.append(self._finding(
                model, "NUSA005", f"delegatecall {why}", severity, offset, fn.name))
        return findings

    def _rule_selfdestruct(self, model, fn) -> List[Finding]:
        findings = []
        body, base = model.body(fn), fn.body_start
        for m in re.finditer(r"\b(?:selfdestruct|suicide)\s*\(", body):
            if model.has_access_control(fn):
                severity, why = "medium", "behind access control (privileged destruction)"
            elif fn.visibility in ("internal", "private"):
                severity, why = "high", "in an internal function (check all callers)"
            else:
                severity, why = "critical", "callable without access control"
            findings.append(self._finding(
                model, "NUSA006", f"selfdestruct {why}", severity, base + m.start(), fn.name))
        return findings

    def _rule_timestamp_randomness(self, model, fn) -> List[Finding]:
        findings = []
        body, base = model.body(fn), fn.body_start
        for m in re.finditer(r"\b(block\.timestamp|blockhash\s*\(|block\.prevrandao|block\.difficulty|\bnow\b)", body):
            token = m.group(1)
            stmt_start = max(body.rfind(";", 0, m.start()), body.rfind("{", 0, m.start()))
            stmt_end = body.find(";", m.start())
            stmt = body[stmt_start: stmt_end if stmt_end != -1 else len(body)]
            in_hash = bool(re.search(r"\b(?:keccak256|sha256|ripemd160)\s*\(", stmt))
            modulo = "%" in stmt
            if token.startswith("blockhash") or "prevrandao" in token or "difficulty" in token:
                findings.append(self._finding(
                    model, "NUSA009",
                    f"Weak randomness source {token.strip('(')} (miner-influenceable)",
                    "high" if (in_hash or modulo) else "medium",
                    base + m.start(), fn.name))
            elif in_hash or modulo:
                findings.append(self._finding(
                    model, "NUSA009",
                    "block.timestamp used as randomness/entropy",
                    "high", base + m.start(), fn.name))
            elif re.search(r"==|!=", stmt):
                findings.append(self._finding(
                    model, "NUSA007",
                    "block.timestamp equality comparison (miner can shift timestamp)",
                    "medium", base + m.start(), fn.name))
            # Deadline checks (require(block.timestamp >= unlock)) are a
            # legitimate pattern and are deliberately not flagged.
        return findings

    def _rule_arithmetic(self, model, fn) -> List[Finding]:
        findings = []
        body, base = model.body(fn), fn.body_start
        version = self._pragma_version(model)
        old_compiler = version is not None and version < (0, 8)
        unchecked_spans: List[Tuple[int, int]] = []
        for m in re.finditer(r"\bunchecked\s*\{", body):
            open_idx = body.index("{", m.start())
            close_idx = _match_delim(body, open_idx, "{", "}")
            if close_idx != -1:
                unchecked_spans.append((open_idx, close_idx))
        if not old_compiler and not unchecked_spans:
            return []
        interesting = set(model.state_vars) | set(fn.params) | {
            "amount", "value", "balance", "balances", "supply", "totalSupply",
            "price", "fee", "total", "shares",
        }
        for line_off, line in self._body_lines(body):
            if "block.timestamp" in line or re.search(r"\bfor\s*\(", line):
                continue
            in_unchecked = any(line_off <= b and line_off + len(line) >= a for a, b in unchecked_spans)
            if not in_unchecked and not old_compiler:
                continue
            # Compound assignment or binary op involving an interesting var.
            # Bare ++/-- (loop counters) deliberately excluded.
            m = re.search(
                r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?(\+=|-=|\*=|/=|%=|"
                r"(?<![+\-*/%<>=!&|])[-+*/%](?![+\-*/%=]))\s*([A-Za-z_]\w*|\d+)",
                line,
            )
            if not m:
                continue
            lhs, rhs = m.group(1), m.group(3)
            if lhs in _KEYWORDS or (lhs not in interesting and rhs not in interesting):
                continue
            if re.search(r"\.(?:add|sub|mul|div|mod)\s*\(", line):
                continue  # SafeMath call, not raw arithmetic
            where = "inside unchecked block" if in_unchecked else "with pre-0.8 compiler (no overflow checks)"
            findings.append(self._finding(
                model, "NUSA008",
                f"Unchecked arithmetic {where}: '{lhs} {m.group(2)} {rhs}'",
                "medium", base + line_off + m.start(), fn.name))
        return findings

    @staticmethod
    def _body_lines(body: str) -> List[Tuple[int, str]]:
        out, offset = [], 0
        for line in body.split("\n"):
            out.append((offset, line))
            offset += len(line) + 1
        return out

    def _rule_privileged(self, model, fn) -> List[Finding]:
        """Rug-pull/centralization: privileged uncapped mint or owner drain."""
        if not model.has_access_control(fn):
            return []
        body = model.body(fn)
        findings = []
        mint = re.search(r"\b_mint\s*\(", body)
        capped = bool(re.search(
            r"\b(?:cap|MAX\w*|maxSupply|totalSupply\s*\(\s*\)\s*\+|_totalSupply\s*\+)[^;]*<=",
            body)) or bool(re.search(r"require\s*\([^;]*(?:cap|MAX|supply)", body, re.IGNORECASE))
        if mint and not capped:
            findings.append(self._finding(
                model, "NUSA010",
                "Privileged uncapped mint (owner can inflate supply)",
                "medium", fn.body_start + mint.start(), fn.name))
        writes = model.state_writes(fn)
        for offset, kind, receiver, _argc in model.external_calls(fn):
            if kind not in ("call", "send", "transfer"):
                continue
            to_owner = bool(re.search(r"\b(owner|_owner|msg\.sender|treasury)\b", receiver))
            value_bearing = kind == "transfer" or bool(
                re.search(r"\{\s*value\s*:", model.src[offset: offset + 80]))
            debited_first = any(w[0] < offset for w in writes)
            if to_owner and value_bearing and not debited_first:
                stmt = model.src[offset : model.src.find(";", offset) if model.src.find(";", offset) != -1 else offset + 200]
                full_drain = "address(this).balance" in stmt.replace(" ", "")
                findings.append(self._finding(
                    model, "NUSA010",
                    "Privileged withdrawal of the full contract balance to owner/sender"
                    if full_drain else
                    "Privileged withdrawal of contract funds to owner/sender "
                    "without debiting an accrued balance first",
                    "high" if full_drain else "medium", offset, fn.name))
                break
        return findings

    def _rule_initializer(self, model, fn) -> List[Finding]:
        if fn.kind != "function" or fn.visibility in ("internal", "private"):
            return []
        if not re.match(r"(initialize|reinitialize|__\w+_init)$", fn.name, re.IGNORECASE):
            return []
        if any(m in ("initializer", "reinitializer") for m in fn.modifiers):
            return []
        body = model.body(fn)
        if re.search(r"require\s*\([^;]*!\s*_?initialized|if\s*\([^;]*_?initialized[^;]*\)\s*(?:\{[^}]*\})?\s*revert", body):
            return []
        if model.has_access_control(fn):
            return []
        if model.state_writes(fn):
            return [self._finding(
                model, "NUSA013",
                f"Unprotected initializer '{fn.name}' sets state with no initializer guard",
                "critical", fn.decl_offset, fn.name)]
        return []

    def _rule_zero_address(self, model, fn) -> List[Finding]:
        body, base = model.body(fn), fn.body_start
        findings = []
        for m in re.finditer(
            r"(?<![\w.])(owner|_owner|admin|_admin|treasury|implementation|_implementation)\s*=(?!=)\s*([A-Za-z_]\w*)",
            body,
        ):
            param = m.group(2)
            if param not in fn.params:
                continue
            if re.search(rf"\b{param}\s*!=\s*address\s*\(\s*0\s*\)|\b{param}\s*==\s*address\s*\(\s*0\s*\)", body):
                continue
            findings.append(self._finding(
                model, "NUSA015",
                f"'{m.group(1)}' set from parameter '{param}' with no zero-address check",
                "low", base + m.start(), fn.name))
        return findings

    def _rule_div_before_mul(self, model, fn) -> List[Finding]:
        findings = []
        body, base = model.body(fn), fn.body_start
        for m in re.finditer(
            r"([A-Za-z_]\w*|\d+)\s*/\s*([A-Za-z_]\w*|\d+)\s*\*\s*([A-Za-z_]\w*|\d+)", body):
            findings.append(self._finding(
                model, "NUSA016",
                "Division before multiplication (precision loss)",
                "low", base + m.start(), fn.name))
        return findings

    def _rule_assembly(self, model) -> List[Finding]:
        findings = []
        for a, b in model.assembly_spans:
            chunk = model.stripped[a : b + 1]
            owner_fn = next(
                (f.name for f in model.functions if f.body_start <= a <= f.body_end), None)
            for m in re.finditer(r"\b(delegatecall|callcode|selfdestruct|suicide)\s*\(", chunk):
                findings.append(self._finding(
                    model, "NUSA014",
                    f"Inline assembly uses {m.group(1)} (bypasses Solidity checks)",
                    "high", a + m.start(), owner_fn))
            for m in re.finditer(r"\bsstore\s*\(", chunk):
                findings.append(self._finding(
                    model, "NUSA014",
                    "Inline assembly writes storage directly (sstore)",
                    "medium", a + m.start(), owner_fn))
        return findings


def audit_api(contract_code: str, address: str) -> Dict[str, Any]:
    auditor = AIContractAuditor()
    result = auditor.audit_contract(contract_code, address)
    return {
        # Original keys, unchanged semantics.
        "contract": address,
        "risk_score": result.risk_score,
        "is_safe": result.is_safe,
        "vulnerabilities": result.vulnerabilities,
        # Additive structured detail.
        "findings": [f.to_dict() for f in result.findings],
        "recommendations": result.recommendations,
        "confidence": result.confidence,
        "language": result.language,
        "analyzed": result.analyzed,
        "coverage_limited": result.coverage_limited,
        "assessment_scope": "source_heuristics_only",
        "usable_as_security_attestation": False,
    }


def _is_hex_root(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _extract_kv_writes(output: str) -> Dict[str, str]:
    writes: Dict[str, str] = {}
    if len(output) > MAX_L2_RENDERED_OUTPUT_BYTES:
        raise ReplayCoverageLimit("wasm_output_budget")
    try:
        raw = output.encode("utf-8")
    except UnicodeError:
        raise ReplayCoverageLimit("invalid_wasm_output_unicode") from None
    if len(raw) > MAX_L2_RENDERED_OUTPUT_BYTES:
        raise ReplayCoverageLimit("wasm_output_budget")
    del raw
    trimmed = output.strip(_RUST_WHITESPACE)
    if trimmed.startswith("kv:"):
        rest = trimmed[3:]
        if "=" in rest:
            key, val = rest.split("=", 1)
            key = key.strip(_RUST_WHITESPACE)
            if key:
                writes[key] = val.strip(_RUST_WHITESPACE)
        return writes
    if trimmed.startswith("{"):
        def reject_constant(value):
            raise ValueError(f"invalid JSON constant {value}")

        def exact_value(value):
            if isinstance(value, float) or (type(value) is int and not -(1 << 63) <= value < (1 << 64)):
                # Python and serde_json may render floats/large numbers
                # differently. Never turn a serialization uncertainty into
                # an automatic fraud allegation.
                raise ReplayCoverageLimit("wasm_json_number_encoding_unverified")
            if isinstance(value, list):
                for item in value:
                    exact_value(item)
            elif isinstance(value, dict):
                for item in value.values():
                    exact_value(item)

        try:
            # The pinned serde_json default rejects nesting beyond 127
            # containers. Treat parser uncertainty as a coverage limit,
            # not an independent execution mismatch.
            bound_json_depth(trimmed.encode("utf-8"), max_depth=127)
        except ValueError:
            raise ReplayCoverageLimit("wasm_json_structure_unverified") from None
        try:
            parsed = json.loads(trimmed, parse_constant=reject_constant)
        except ValueError:
            return writes
        except RecursionError:
            raise ReplayCoverageLimit("wasm_json_structure_unverified") from None
        try:
            # Python accepts escaped lone surrogates that serde_json rejects.
            validate_json_strings(parsed)
        except UnicodeError:
            raise ReplayCoverageLimit("wasm_json_unicode_unverified") from None
        if isinstance(parsed, dict) and isinstance(parsed.get("kv"), dict):
            # serde_json uses ordered keys unless preserve_order is enabled.
            # Match the L2 VM cap and JSON's UTF-8, compact representation.
            for k, v in sorted(parsed["kv"].items()):
                if not k:
                    continue
                if len(writes) >= MAX_L2_STORAGE_WRITES:
                    break
                exact_value(v)
                writes[k] = v if isinstance(v, str) else json.dumps(
                    v, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                )
    return writes


class RollupWatchdogAuditor:
    """Monitors L1 Optimistic Rollup batches and challenges anomalous state roots."""

    def __init__(self, client: NusaClient, journal: Optional[ChallengeJournal] = None) -> None:
        self.client = client
        if journal is not None and (journal.chain_id != client.chain_id or journal.signer != client.keypair.address):
            raise ValueError("challenge journal does not match client scope")
        self.journal = journal
        # Direct test/development clients can omit durable journal. Even
        # there, ambiguous submission results must never trigger an automatic
        # re-sign in the same process. Stop signing if this bound is reached.
        self._unknown_challenges: Set[Tuple[str, int]] = set()
        self._lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self.challenged_batches: Deque[Tuple[str, int]] = deque(
            maxlen=MAX_CHALLENGED_BATCHES
        )
        self._challenged_index: Set[Tuple[str, int]] = set()
        self._retry_after: OrderedDict[Tuple[str, int], Tuple[int, float]] = OrderedDict()
        self._clock = time.monotonic
        self._wall_clock = time.time
        self._scan_scope: Optional[str] = None
        self._last_global_scan: Optional[Dict[str, Any]] = None
        self._last_global_at: Optional[float] = None
        self._last_successful_global_at: Optional[float] = None
        self._last_successful_global_wall: Optional[int] = None
        self.last_scan: Dict[str, Any] = {
            "scanned_at": 0,
            "rollups_checked": 0,
            "batches_checked": 0,
            "anomalies": [],
            "challenges": [],
            "coverage_complete": False,
            "error": None,
        }

    def _can_retry(self, key: Tuple[str, int]) -> bool:
        return self._retry_after.get(key, (0, 0.0))[1] <= self._clock()

    def _defer_retry(self, key: Tuple[str, int]) -> None:
        count = min(self._retry_after.get(key, (0, 0.0))[0] + 1, 5)
        delay = min(CHALLENGE_RETRY_MAX_SECS, CHALLENGE_RETRY_BASE_SECS * 2 ** (count - 1))
        self._retry_after[key] = (count, self._clock() + delay)
        self._retry_after.move_to_end(key)
        if len(self._retry_after) > MAX_CHALLENGED_BATCHES:
            self._retry_after.popitem(last=False)

    def _remember_unknown(self, key: Tuple[str, int]) -> None:
        if len(self._unknown_challenges) < MAX_CHALLENGED_BATCHES:
            self._unknown_challenges.add(key)

    def _verify_journal_identity(self) -> None:
        if self.journal is not None:
            self.client.verify_chain_identity(self.journal.chain_fingerprint)

    def _reconcile_entry(self, entry: Dict[str, Any]) -> str:
        # A mismatch/unavailable identity must never advance a journal record.
        self._verify_journal_identity()
        # Query only the already-configured node (existing GET endpoints),
        # never a URL or operation ID extracted from remote free-form data.
        receipt = batch = None
        try:
            receipt = self.client.get_journaled_module_receipt(entry["op_id"])
        except Exception:
            pass
        try:
            batch = self.client.get_journaled_rollup_batch(entry["rollup_id"], int(entry["batch_id"]))
        except Exception:
            pass
        # Recheck after the reads as well; leave reservation pending if the
        # configured endpoint changed or became unavailable during observation.
        self._verify_journal_identity()
        return self.journal.observe(entry["op_id"], receipt, batch)

    def _record_scan(self, summary: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self.last_scan = summary
            if summary["scope"] == "global":
                # Preserve the last global attempt independently of manual
                # subset previews. Only successful live full-scope replay
                # advances the last successful global coverage timestamp.
                self._last_global_scan = summary
                self._last_global_at = self._clock()
                if summary.get("coverage_complete"):
                    self._last_successful_global_at = self._last_global_at
                    self._last_successful_global_wall = summary["scanned_at"]
        return summary

    def status(self, poll_secs: Optional[float] = None) -> Dict[str, Any]:
        if poll_secs is None:
            poll_secs = _watchdog_poll_seconds()
        with self._lock:
            now = self._clock()
            age = (max(0, int(now - self._last_global_at))
                   if self._last_global_at is not None else None)
            good_age = (max(0, int(now - self._last_successful_global_at))
                        if self._last_successful_global_at is not None else None)
            global_scan = self._last_global_scan
            readiness = ("scanning" if self._scan_scope == "global" else
                         "not_scanned" if global_scan is None else
                         "stale" if age is not None and age > max(30, poll_secs * 3) else
                         "limited" if global_scan.get("error") or global_scan.get("coverage_limitations") else
                         "anomaly" if global_scan.get("anomalies") else
                         "idle" if not global_scan.get("challengeable_batches") else
                         "dry_run" if global_scan.get("dry_run") else
                         "covered" if global_scan.get("coverage_complete") else "limited")
            # Latest result is retained for API compatibility. These global
            # fields are explicit and cannot be overwritten by subset scans.
            return {
                **self.last_scan,
                "scan_in_progress": self._scan_lock.locked(),
                "scan_in_progress_scope": self._scan_scope,
                "watchdog_status": readiness,
                "last_global_scan_at": global_scan["scanned_at"] if global_scan else None,
                "last_global_scan_source": global_scan.get("scan_source") if global_scan else None,
                "global_coverage_current": readiness == "covered",
                "last_global_scan_age_secs": age,
                "last_global_coverage_complete": bool(global_scan and global_scan.get("coverage_complete")),
                "last_successful_global_scan_at": self._last_successful_global_wall,
                "last_successful_global_scan_age_secs": good_age,
                "global_earliest_finalization_at": (global_scan.get("earliest_finalization_at")
                                                    if global_scan else None),
            }

    def _is_challenged(self, key: Tuple[str, int]) -> bool:
        with self._lock:
            return key in self._challenged_index

    def _mark_challenged(self, key: Tuple[str, int]) -> None:
        with self._lock:
            if key in self._challenged_index:
                return
            if len(self.challenged_batches) == self.challenged_batches.maxlen:
                evicted = self.challenged_batches[0]
                self._challenged_index.discard(evicted)
            self.challenged_batches.append(key)
            self._challenged_index.add(key)

    def inspect_optimistic_batch(
        self,
        rollup: Dict[str, Any],
        batch: Dict[str, Any],
        prev_expected_root: str,
        limitations: Optional[List[Dict[str, Any]]] = None,
        batch_txs: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Detect structural or deterministic state-root anomalies in an Optimistic batch."""
        if batch.get("finalized") or batch.get("reverted"):
            return None

        batch_id = _bounded_uint(batch["batch_id"])
        claimed_root = batch.get("state_root", "")
        prev_root = batch.get("prev_state_root", "")
        # Historical optimistic batches may contain malformed commitments.
        # A bounded/redacted observation must not hide an otherwise exact
        # deterministic mismatch. Never copy arbitrary root text into the
        # summary or signed proof evidence.
        if not isinstance(claimed_root, str):
            raise ValueError("invalid claimed root type")
        if not isinstance(prev_root, str):
            raise ValueError("invalid predecessor type")
        claimed_well_formed = _is_hex_root(claimed_root)
        root_observation = {"claimed_state_root": claimed_root if claimed_well_formed else None}
        if not claimed_well_formed:
            raw_root = claimed_root.encode("utf-8")
            root_observation.update({
                "claimed_state_root_sha256": hashlib.sha256(raw_root).hexdigest(),
                "claimed_state_root_length_bytes": len(raw_root),
            })
        prev_well_formed = prev_root == "genesis_root" or _is_hex_root(prev_root)
        expected_well_formed = (not prev_expected_root or prev_expected_root == "genesis_root"
                                or _is_hex_root(prev_expected_root))
        tx_count = _bounded_uint(batch["tx_count"])
        if tx_count > MAX_BATCH_TXS:
            raise ValueError("batch tx_count out of range")
        reasons: List[str] = []

        if not claimed_root or (tx_count > 0 and claimed_root == "genesis_root"):
            reasons.append("missing_or_unchanged_state_root")
        elif not claimed_well_formed:
            reasons.append("malformed_non_hex_state_root")

        if prev_expected_root and prev_root != prev_expected_root:
            # Roots are shown separately only when well-formed; don't
            # propagate arbitrary predecessor strings from older snapshots.
            reasons.append("prev_state_root_mismatch")

        if batch_txs is None:
            batch_txs = [
                tx for tx in rollup.get("transactions", [])
                if _bounded_uint(tx["batch_id"]) == batch_id
            ]
        if len(batch_txs) != tx_count:
            reasons.append(
                f"tx_count_mismatch(declared={tx_count},actual={len(batch_txs)})"
            )

        pre_snap = batch.get("pre_batch_state")
        replay_complete = True
        deterministic_mismatch = False

        def note_limit(reason):
            nonlocal replay_complete
            replay_complete = False
            if limitations is not None:
                limitations.append({"rollup_id": rollup.get("rollup_id"),
                                    "batch_id": batch_id, "reason": reason})

        if not prev_well_formed:
            note_limit("invalid_predecessor_encoding")
        if not expected_well_formed:
            note_limit("invalid_retained_predecessor_anchor")
        if not replay_complete:
            pass
        elif pre_snap is not None and len(batch_txs) == tx_count:
            try:
                recomputed = self._recompute_batch_root(prev_root, pre_snap, batch_txs)
            except BatchExecutionAnomaly as anomaly:
                deterministic_mismatch = True
                reasons.append(anomaly.reason)
            except ReplayCoverageLimit as limit:
                note_limit(str(limit))
            else:
                if recomputed is not None and recomputed != claimed_root:
                    deterministic_mismatch = True
                    reasons.append(
                        f"deterministic_root_mismatch(expected={recomputed},claimed={claimed_root if claimed_well_formed else 'malformed'})"
                    )
            if any((tx.get("data") or [])[:4] == [0, 97, 115, 109] for tx in batch_txs):
                note_limit("wasm_execution_output_used_not_independent_vm")
        elif pre_snap is None:
            note_limit("missing_pre_batch_state")
        else:
            note_limit("incomplete_transaction_history")

        if not reasons:
            return None

        return {
            "rollup_id": rollup.get("rollup_id"),
            "batch_id": batch_id,
            **root_observation,
            "prev_state_root": prev_root if prev_well_formed else None,
            "reasons": reasons,
            # Only a complete, deterministic replay may trigger a signed
            # challenge. Structural observations remain visible to operators.
            "challenge_eligible": replay_complete and deterministic_mismatch,
        }

    def _recompute_batch_root(
        self,
        prev_root: str,
        pre_snap: Dict[str, Any],
        batch_txs: List[Dict[str, Any]],
    ) -> Optional[str]:
        if not isinstance(pre_snap, dict) or not isinstance(pre_snap.get("balances"), dict) or not isinstance(pre_snap.get("storage"), dict):
            raise ReplayCoverageLimit("invalid_pre_batch_state")
        balances: Dict[str, int] = {}
        for addr, raw in pre_snap["balances"].items():
            if not isinstance(addr, str):
                raise ReplayCoverageLimit("invalid_balance_address")
            amt = _bounded_uint(raw)
            if amt:
                balances[addr] = amt
        storage = pre_snap["storage"].copy()
        if any(not isinstance(k, str) or not isinstance(v, str) for k, v in storage.items()):
            raise ReplayCoverageLimit("invalid_storage_encoding")
        tx_outputs: List[Tuple[str, str]] = []
        if len(batch_txs) > MAX_BATCH_TXS:
            raise ReplayCoverageLimit("batch_transaction_budget")
        seen_hashes: Set[str] = set()
        validated = []
        # Validate the entire reported input set first: an earlier execution
        # anomaly must not hide a later impossible remote input shape.
        for tx in batch_txs:
            tx_hash = tx.get("tx_hash")
            from_addr = tx.get("from")
            to_addr = tx.get("to")
            if any(not isinstance(v, str) or not v for v in (tx_hash, from_addr, to_addr)):
                raise ReplayCoverageLimit("invalid_transaction_identity")
            if (len(tx_hash.encode("utf-8")) > MAX_L2_TX_HASH_LEN or tx_hash in seen_hashes
                    or any(len(v.encode("utf-8")) > MAX_L2_ADDRESS_LEN or v.startswith("system:")
                           for v in (from_addr, to_addr))):
                raise ReplayCoverageLimit("invalid_or_duplicate_admitted_transaction_identity")
            seen_hashes.add(tx_hash)
            # Rust marks a reverted transaction pending with batch_id=0,
            # and clears this flag on admission to a subsequent batch.
            # An impossible retained marker is an input gap, not fraud.
            if "reverted_pending" in tx and tx["reverted_pending"] is not False:
                raise ReplayCoverageLimit("invalid_or_reverted_batch_transaction")
            try:
                value = _bounded_uint(tx.get("value"))
            except (TypeError, ValueError):
                # Rust serializes admitted amounts as u128. A malformed
                # reported integer is not a deterministic execution failure.
                raise ReplayCoverageLimit("invalid_admitted_transaction_value") from None
            raw_data = tx.get("data")
            if (not isinstance(raw_data, list) or len(raw_data) > MAX_L2_TX_DATA_BYTES
                    or any(type(b) is not int or not 0 <= b <= 255 for b in raw_data)):
                raise ReplayCoverageLimit("invalid_transaction_data")
            data_bytes = bytes(raw_data)
            exec_out = tx.get("execution_output")
            if exec_out is not None and not isinstance(exec_out, str):
                raise ReplayCoverageLimit("invalid_execution_output")
            is_wasm = len(data_bytes) >= 4 and data_bytes[:4] == b"\x00asm"
            if is_wasm and exec_out is None:
                raise ReplayCoverageLimit("missing_wasm_execution_output")
            validated.append((tx_hash, from_addr, to_addr, value, data_bytes, exec_out, is_wasm))

        for tx_hash, from_addr, to_addr, value, data_bytes, exec_out, is_wasm in validated:
            if value > 0:
                from_bal = balances.get(from_addr, 0)
                if value > from_bal:
                    raise BatchExecutionAnomaly(
                        "insufficient_balance_in_batch_tx"
                    )
                rem = from_bal - value
                if rem == 0:
                    balances.pop(from_addr, None)
                else:
                    balances[from_addr] = rem
                updated = balances.get(to_addr, 0) + value
                if updated > MAX_U128:
                    raise BatchExecutionAnomaly("recipient_l2_balance_overflow")
                balances[to_addr] = updated

            if is_wasm:
                out_str = str(exec_out)
                for k, v in _extract_kv_writes(out_str).items():
                    storage[f"ns:{to_addr}:{from_addr}:{k}"] = v
                storage[f"tx:{tx_hash}:output"] = out_str
                tx_outputs.append((tx_hash, out_str))
            elif len(data_bytes) > 0:
                data_hash = hash_unsigned_tx(data_bytes).hex()
                storage[f"tx:{tx_hash}:data"] = data_hash
                tx_outputs.append((tx_hash, f"data:{data_hash}"))
            else:
                tx_outputs.append((tx_hash, f"transfer:{value}"))

        return compute_l2_state_root(prev_root, balances, storage, tx_outputs)

    def scan_and_challenge(
        self,
        dry_run: Optional[bool] = None,
        rollup_ids: Optional[List[str]] = None,
        *,
        source: str = "manual",
    ) -> Dict[str, Any]:
        if source not in ("manual", "scheduled"):
            raise ValueError("invalid watchdog scan source")
        # Never queue unbounded HTTP worker threads behind a slow scan.
        # The lock also guarantees challenge submissions remain serialized.
        if not self._scan_lock.acquire(blocking=False):
            raise ScanBusy("watchdog scan already running")
        started = time.monotonic()
        scope = "global" if rollup_ids is None else "targeted"
        with self._lock:
            self._scan_scope = scope
        try:
            return self._scan(dry_run, rollup_ids, started, source)
        finally:
            with self._lock:
                self._scan_scope = None
                self._scan_lock.release()

    def _scan(self, dry_run, rollup_ids, started, source):
        effective_dry_run = self.client.dry_run or bool(dry_run)
        target_ids: Optional[Set[str]] = None
        if rollup_ids is not None:
            if not isinstance(rollup_ids, list) or not 1 <= len(rollup_ids) <= 100:
                raise ValueError("rollup_ids must contain 1..100 IDs or be omitted")
            target_ids = set()
            for rid in rollup_ids:
                sanitize_path_segment(rid, "rollup_id")
                target_ids.add(rid)
        anomalies: List[Dict[str, Any]] = []
        challenges: List[Dict[str, Any]] = []
        limitations: List[Dict[str, Any]] = []
        batches_checked = 0
        batches_replayed = 0
        rollups_checked = 0
        challenge_attempts = 0
        challengeable_batches = 0
        out_of_scope_rollups = 0
        earliest_finalization_at: Optional[int] = None
        near_finalization = 0
        error = None
        identity_verified = True
        if self.journal is not None and not effective_dry_run:
            try:
                self._verify_journal_identity()
            except Exception:
                identity_verified = False
                error = "chain_identity_unavailable_or_mismatch"
                limitations.append({"reason": error})
        rollups = []
        if identity_verified:
            try:
                rollups = self.client.list_rollups()
                if not isinstance(rollups, list):
                    raise ValueError("invalid rollup list")
            except Exception:
                # Do not expose upstream exception messages (URLs/headers/body).
                rollups = []
                error = "rollup_snapshot_unavailable"
                limitations.append({"reason": error})

        if self.journal is not None and not effective_dry_run and identity_verified and target_ids is None:
            try:
                for entry in self.journal.pending():
                    self._reconcile_entry(entry)
                if self.journal.pending_count():
                    limitations.append({"reason": "journal_receipts_unresolved"})
            except Exception:
                limitations.append({"reason": "journal_reconciliation_unavailable"})
        selected_ids = set()
        ids = Counter(r.get("rollup_id") for r in rollups
                      if isinstance(r, dict) and isinstance(r.get("rollup_id"), str))
        for rollup in rollups:
            if not isinstance(rollup, dict):
                limitations.append({"reason": "malformed_rollup_snapshot"})
                continue
            rollup_id = rollup.get("rollup_id")
            if target_ids is not None and isinstance(rollup_id, str) and rollup_id not in target_ids:
                continue
            safe_id = None
            try:
                sanitize_path_segment(rollup_id, "rollup_id")
                safe_id = rollup_id
                if ids[rollup_id] != 1:
                    raise ValueError("duplicate rollup")
                if rollup.get("rollup_type") not in KNOWN_ROLLUP_TYPES or type(rollup.get("active")) is not bool:
                    raise ValueError("malformed rollup type/activity")
                if rollup["rollup_type"] != "Optimistic" or not rollup["active"]:
                    out_of_scope_rollups += 1
                    continue
                watermark = _bounded_uint(rollup["pruned_through_batch_id"])
                next_id = _bounded_uint(rollup["next_batch_id"])
                batches = rollup.get("batches")
                transactions = rollup.get("transactions")
                tip_root = rollup.get("state_root")
                if not isinstance(batches, list) or not isinstance(transactions, list) or not isinstance(tip_root, str):
                    raise ValueError("missing history")
                # Build one index, retaining original transaction order. A
                # pruned chain only removes a contiguous prefix. Gaps, bad
                # flags, an omitted tail or dangling tx IDs indicate an
                # incomplete/invalid snapshot rather than safe zero work.
                active_batch_ids = set()
                retained = {}
                last_id = watermark
                last_nonreverted_root = None
                finalized_seen_after_pending = False
                pending_seen = False
                deadlines = []
                for batch in batches:
                    bid = _bounded_uint(batch["batch_id"])
                    if bid != last_id + 1:
                        raise ValueError("noncontiguous retained history")
                    last_id = bid
                    flags = (batch.get("finalized"), batch.get("reverted"))
                    if any(type(v) is not bool for v in flags) or all(flags):
                        raise ValueError("invalid batch status flags")
                    root = batch.get("state_root")
                    count = _bounded_uint(batch["tx_count"])
                    timestamp = _bounded_uint(batch["timestamp"])
                    deadline = _bounded_uint(batch["challenge_period_end"])
                    if not isinstance(root, str) or not 1 <= count <= MAX_BATCH_TXS:
                        raise ValueError("invalid retained batch metadata")
                    if deadline != timestamp + OPTIMISTIC_CHALLENGE_SECS:
                        raise ValueError("invalid challenge deadline")
                    retained[bid] = batch
                    if not batch["reverted"]:
                        last_nonreverted_root = root
                        if batch["finalized"] and pending_seen:
                            finalized_seen_after_pending = True
                        elif not batch["finalized"]:
                            pending_seen = True
                            active_batch_ids.add(bid)
                            deadlines.append(deadline)
                if next_id != last_id + 1 or finalized_seen_after_pending:
                    raise ValueError("inconsistent rollup tail or finalization order")
                if last_nonreverted_root is not None:
                    if tip_root != last_nonreverted_root:
                        raise ValueError("tip root inconsistent with retained history")
                elif watermark or tip_root != "genesis_root":
                    raise ValueError("missing retained state anchor")
                by_batch: Dict[int, List[Dict[str, Any]]] = {}
                tx_counts: Dict[int, int] = {}
                hashes = set()
                for tx in transactions:
                    bid = _bounded_uint(tx["batch_id"])
                    tx_hash = tx.get("tx_hash")
                    if not isinstance(tx_hash, str) or not tx_hash or tx_hash in hashes:
                        raise ValueError("invalid or duplicate transaction identity")
                    hashes.add(tx_hash)
                    if bid and (bid not in retained or retained[bid]["reverted"]):
                        raise ValueError("dangling transaction batch")
                    if bid:
                        tx_counts[bid] = tx_counts.get(bid, 0) + 1
                        if tx_counts[bid] > MAX_BATCH_TXS:
                            raise ValueError("oversized batch tx history")
                    if bid in active_batch_ids:
                        by_batch.setdefault(bid, []).append(tx)
                # Active count mismatches are surfaced by the existing
                # batch inspector, never signed. Missing finalized history
                # also prevents global completeness, even if not actionable.
                if any(batch["finalized"] and tx_counts.get(bid, 0) != _bounded_uint(batch["tx_count"])
                       for bid, batch in retained.items()):
                    raise ValueError("incomplete finalized history")
                selected_ids.add(rollup_id)
            except (TypeError, ValueError, KeyError, AttributeError):
                limitation = {"reason": "malformed_rollup_history"}
                if safe_id is not None:
                    limitation["rollup_id"] = safe_id
                limitations.append(limitation)
                continue
            challengeable_batches += len(active_batch_ids)
            for deadline in deadlines:
                earliest_finalization_at = (deadline if earliest_finalization_at is None
                                            else min(earliest_finalization_at, deadline))
                if deadline <= int(self._wall_clock()) + WATCHDOG_DEADLINE_ALERT_SECS:
                    near_finalization += 1
            rollups_checked += 1
            if watermark:
                limitations.append({"rollup_id": rollup_id,
                                    "reason": "history_pruned_before_retained_anchor",
                                    "pruned_through_batch_id": watermark})
            prev_expected_root = "" if watermark else "genesis_root"
            submitted_from_snapshot = False
            for batch in batches:
                if batch.get("reverted"):
                    continue
                bid = _bounded_uint(batch["batch_id"])
                batches_checked += 1
                if bid not in active_batch_ids:
                    # Finalized batches cannot be challenged, but preserve
                    # their root as the retained successor's anchor.
                    prev_expected_root = str(batch.get("state_root", ""))
                    continue
                before = len(limitations)
                try:
                    anomaly = self.inspect_optimistic_batch(
                        rollup, batch, prev_expected_root, limitations, by_batch.get(bid, []))
                    if len(limitations) == before:
                        batches_replayed += 1
                except (TypeError, ValueError, KeyError, AttributeError, OverflowError, UnicodeError):
                    # Malformed or non-reproducible data is an observation
                    # gap, never an independently proven fraud allegation.
                    anomaly = None
                    limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                        "reason": "batch_replay_input_invalid"})
                prev_expected_root = str(batch.get("state_root", ""))
                if anomaly is None:
                    continue
                anomalies.append(anomaly)
                if not anomaly.get("challenge_eligible"):
                    continue
                key = (rollup_id, bid)
                if self._is_challenged(key):
                    continue
                # A live challenge can revert the disputed batch and its
                # descendants. Never sign more than one challenge against
                # the same rollup snapshot (including uncertain outcomes).
                if submitted_from_snapshot and not effective_dry_run:
                    limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                        "reason": "fresh_snapshot_required_after_challenge"})
                    continue
                if not effective_dry_run:
                    if key in self._unknown_challenges or len(self._unknown_challenges) >= MAX_CHALLENGED_BATCHES:
                        limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                            "reason": "challenge_outcome_unknown_no_resend"})
                        continue
                    if self.journal is not None:
                        try:
                            reserved = self.journal.reserved(rollup_id, bid)
                        except Exception:
                            limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                                "reason": "challenge_journal_unavailable"})
                            continue
                        if reserved:
                            limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                                "reason": "challenge_journal_attempt_reserved"})
                            continue
                if not effective_dry_run and not self._can_retry(key):
                    limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                        "reason": "challenge_retry_deferred"})
                    continue
                if challenge_attempts >= MAX_CHALLENGES_PER_SCAN:
                    limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                        "reason": "challenge_budget_exhausted"})
                    continue
                if self.journal is not None and not effective_dry_run:
                    if not identity_verified:
                        continue
                    try:
                        self._verify_journal_identity()
                    except Exception:
                        identity_verified = False
                        error = "chain_identity_unavailable_or_mismatch"
                        limitations.append({"reason": error})
                        continue
                challenge_attempts += 1
                submitted_from_snapshot = True
                evidence = json.dumps(
                    {"auditor": self.client.keypair.address, "detected_at": int(time.time()), **anomaly},
                    separators=(",", ":"),
                ).encode("utf-8")
                try:
                    if self.journal is not None and not effective_dry_run:
                        root_digest = (anomaly.get("claimed_state_root_sha256")
                                       or hashlib.sha256(anomaly["claimed_state_root"].encode("utf-8")).hexdigest())
                        challenge_res = self.client.submit_journaled_fraud_proof(
                            rollup_id=rollup_id, batch_id=bid, proof_bytes=evidence,
                            before_send=lambda op_id: self.journal.reserve(rollup_id, bid, root_digest, op_id))
                        entry = self.journal.get(rollup_id, bid)
                        if entry is None:
                            raise RuntimeError("missing durable challenge reservation")
                        observed = self._reconcile_entry(entry)
                        # Never call a challenge successful solely because
                        # the POST returned success. Require the exact receipt
                        # and fresh reverted batch observation as well.
                        challenge_res = {
                            "success": observed == "receipt_and_reversion_observed",
                            "pending": observed in ("prepared", "receipt_success_pending_state"),
                            "journal_status": observed,
                        }
                    else:
                        challenge_res = self.client.submit_fraud_proof(
                            rollup_id=rollup_id, batch_id=bid, proof_bytes=evidence,
                            dry_run=effective_dry_run,
                        )
                    # Dry run is monotonic even if an upstream result lies.
                    if (not effective_dry_run and not challenge_res.get("dry_run")
                            and not challenge_res.get("pending") and challenge_res.get("success") is True):
                        self._mark_challenged(key)
                        self._retry_after.pop(key, None)
                    # Expose only the outcome, never arbitrary returned
                    # payloads, signatures, headers, or exception messages.
                    safe_result = {
                        k: challenge_res[k] for k in ("success", "dry_run", "unsigned", "payload_redacted")
                        if type(challenge_res.get(k)) is bool
                    }
                    if challenge_res.get("pending") is True:
                        safe_result["pending"] = True
                        safe_result["success"] = False
                    if self.journal is not None and isinstance(challenge_res.get("journal_status"), str):
                        safe_result["journal_status"] = challenge_res["journal_status"]
                    if effective_dry_run:
                        safe_result["dry_run"] = True
                    elif safe_result.get("success") is not True or safe_result.get("dry_run"):
                        if (challenge_res.get("pending") is True or challenge_res.get("dry_run") is True
                                or type(challenge_res.get("success")) is not bool):
                            self._remember_unknown(key)
                        else:
                            self._defer_retry(key)
                        limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                            "reason": "challenge_not_confirmed"})
                except Exception:
                    # Do not issue an automatic retry here; the outcome may
                    # be ambiguous. The next scan reads current chain state
                    # before considering a fresh signed challenge.
                    safe_result = {"success": False, "error": "challenge_submission_unconfirmed"}
                    if not effective_dry_run:
                        self._remember_unknown(key)
                    limitations.append({"rollup_id": rollup_id, "batch_id": bid,
                                        "reason": "challenge_submission_unconfirmed"})
                challenges.append({"rollup_id": rollup_id, "batch_id": bid, "result": safe_result})

        if target_ids is not None:
            for missing in sorted(target_ids - selected_ids):
                limitations.append({"rollup_id": missing, "reason": "target_not_observed"})
        full_scope = target_ids is None
        replay_coverage_complete = (challengeable_batches > 0
                                    and batches_replayed == challengeable_batches
                                    and not limitations)
        summary = {
            "scanned_at": int(self._wall_clock()),
            "scope": "global" if full_scope else "targeted",
            "scan_source": source,
            "durable_challenge_journal_enabled": self.journal is not None,
            "coverage_domain": "observed_optimistic_unfinalized_batches",
            "independent_da_verified": False,
            "rollups_observed": len(rollups),
            "rollups_out_of_scope": out_of_scope_rollups,
            "challengeable_batches": challengeable_batches,
            "earliest_finalization_at": earliest_finalization_at,
            "near_or_past_earliest_finalization": near_finalization,
            "replay_coverage_complete": replay_coverage_complete,
            "duration_ms": round((time.monotonic() - started) * 1000, 2),
            "dry_run": effective_dry_run,
            "rollups_checked": rollups_checked,
            "batches_checked": batches_checked,
            "batches_replayed": batches_replayed,
            "challenge_attempts": challenge_attempts,
            "anomalies": anomalies,
            "challenges": challenges,
            "coverage_limitations": limitations,
            "coverage_complete": (full_scope and not effective_dry_run
                                  and replay_coverage_complete and not anomalies),
            "error": error,
        }
        return self._record_scan(summary)


def _create_default_client() -> NusaClient:
    return NusaClient()


def _create_default_journal(client: NusaClient) -> Optional[ChallengeJournal]:
    if client.dry_run:
        return None
    path = os.getenv("AUDITOR_CHALLENGE_JOURNAL_PATH", "")
    fingerprint = os.getenv("AUDITOR_CHAIN_FINGERPRINT", "")
    if not path or not fingerprint or not client.nonce_file:
        raise RuntimeError("live auditor requires private durable journal, chain fingerprint and nonce path")
    # Check the independent pin before opening or creating durable intent state.
    client.verify_chain_identity(fingerprint)
    return ChallengeJournal(path, client.chain_id, client.keypair.address, fingerprint)


nusa_client = _create_default_client()
watchdog = RollupWatchdogAuditor(nusa_client, _create_default_journal(nusa_client))
_stop_event = threading.Event()


def _watchdog_loop(poll_secs: float) -> None:
    failures = 0
    while not _stop_event.is_set():
        try:
            summary = watchdog.scan_and_challenge(source="scheduled")
            failures = min(failures + 1, 5) if summary["error"] else 0
        except ScanBusy:
            pass
        except Exception:  # pragma: no cover - background resilience
            failures = min(failures + 1, 5)
            watchdog._record_scan({
                    "scanned_at": int(time.time()),
                    "scope": "global",
                    "scan_source": "scheduled",
                    "dry_run": watchdog.client.dry_run,
                    "rollups_checked": 0,
                    "batches_checked": 0,
                    "anomalies": [],
                    "challenges": [],
                    "error": "watchdog_scan_failed",
                    "coverage_complete": False,
                })
        # Back off unavailable node reads; don't hammer the node during
        # sustained outages. Event wait remains interruptible on shutdown.
        _stop_event.wait(min(max(poll_secs, 300), poll_secs * 2 ** failures))


if FastAPI is not None:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        poll_secs = _watchdog_poll_seconds()
        thread: Optional[threading.Thread] = None
        if poll_secs > 0:
            _stop_event.clear()
            thread = threading.Thread(
                target=_watchdog_loop,
                args=(poll_secs,),
                name="l3-rollup-auditor",
                daemon=True,
            )
            thread.start()
        try:
            yield
        finally:
            _stop_event.set()
            if thread is not None and thread.is_alive():
                thread.join(timeout=1.0)

    app = FastAPI(title="ZRAX AI Auditor", version="0.3.0", lifespan=lifespan)
    app.add_middleware(StrictJSONMiddleware, max_bytes=MAX_BODY_BYTES)
    app.add_middleware(ApiKeyAuthMiddleware, api_key_env="L3_API_KEY")
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=MAX_BODY_BYTES)

    @app.get("/health")
    def health() -> Dict[str, Any]:
        poll_secs = _watchdog_poll_seconds()
        status = watchdog.status(poll_secs)
        # "healthy" is process liveness, independent of actual watchdog
        # readiness. Last successful global scan uses a monotonic age.
        return {
            "status": "healthy",
            "service": "nusa-l3-auditor",
            "dry_run": nusa_client.dry_run,
            "watchdog_status": status["watchdog_status"],
            "last_scan_age_secs": status["last_global_scan_age_secs"],
            "last_successful_global_scan_age_secs": status["last_successful_global_scan_age_secs"],
            "watchdog_poll_enabled": poll_secs > 0,
            "durable_challenge_journal_enabled": watchdog.journal is not None,
        }

    @app.post("/audit")
    def audit(payload: AuditRequest) -> Dict[str, Any]:
        return audit_api(payload.contract_code, payload.address)

    @app.get("/rollups/status")
    def rollups_status() -> Dict[str, Any]:
        return watchdog.status()

    @app.post("/rollups/scan")
    def rollups_scan(payload: Optional[ScanRequest] = None) -> Dict[str, Any]:
        try:
            return watchdog.scan_and_challenge(
                dry_run=payload.dry_run if payload is not None else None,
                rollup_ids=payload.rollup_ids if payload is not None else None,
            )
        except ScanBusy as exc:
            raise HTTPException(status_code=409, detail="watchdog scan already running") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
else:  # pragma: no cover
    app = None


if __name__ == "__main__":
    if uvicorn is None or app is None:
        raise RuntimeError("fastapi and uvicorn are required to run the HTTP server")
    port = int(os.getenv("NUSA_AI_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
