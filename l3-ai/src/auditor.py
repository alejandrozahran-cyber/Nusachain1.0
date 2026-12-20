"""NUSA Chain Layer-3 AI Smart Contract & Rollup Watchdog Auditor."""

from __future__ import annotations

from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import json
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
from security import (  # noqa: E402
    ApiKeyAuthMiddleware,
    AuditRequest,
    MAX_BODY_BYTES,
    MaxBodySizeMiddleware,
    ScanRequest,
    sanitize_path_segment,
)

MAX_CHALLENGED_BATCHES = 1000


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


# ---------------------------------------------------------------------------
# Structured static-analysis rule engine for contract source text.
#
# Input reality: POST /audit receives a free-form ``contract_code`` string
# (security.AuditRequest, <=128 KiB). No language is declared and the repo
# contains no .sol/.wat samples; the previous 3 regexes were Solidity-shaped
# (selfdestruct / onlyOwner / _mint), and Nusa contracts themselves are WASM
# modules (src/vm/wasm.rs). So this engine analyzes Solidity-like source in
# depth and WAT module text for the few generic properties that can be
# checked honestly without inventing a host API. Binary/hex/unrecognized
# input is reported as unanalyzable (fail closed) instead of "safe".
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


def _strip_comments_and_strings(src: str) -> str:
    """Blank comments and string literals, preserving length and newlines."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i : i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif src[i] in "\"'":
            quote = src[i]
            j = i + 1
            while j < n and src[j] != quote and src[j] != "\n":
                if src[j] == "\\":
                    j += 1
                j += 1
            j = min(j + 1, n)
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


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
        stripped = _strip_comments_and_strings(original)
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
        self.balanced = self.src.count("{") == self.src.count("}")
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
        code = contract_code or ""
        if self._looks_like_wat(code):
            findings, confidence = self._audit_wat(code)
            return self._result(address, findings, confidence, "wat", analyzed=True)
        model = _SourceModel(code)
        has_body = any(f.body_start != -1 for f in model.functions)
        if not model.contracts and not has_body:
            findings = [self._finding(model, "NUSA000", "No analyzable contract source", "info", 0)]
            return self._result(address, findings, 10.0, "unknown", analyzed=False)
        findings = self._run_rules(model)
        confidence = 75.0
        if model.pragma:
            confidence += 5.0
        if not model.balanced:
            confidence -= 35.0
        if not model.contracts:
            confidence -= 15.0  # bare snippet: state/inheritance unknown
        if not has_body:
            confidence -= 30.0  # interface/declarations only: nothing to audit
        return self._result(address, findings, max(10.0, confidence), "solidity", analyzed=True)

    def _result(self, address, findings, confidence, language, analyzed) -> AuditResult:
        findings = sorted(findings, key=lambda f: (-_SEVERITY_WEIGHT[f.severity], f.line, f.rule_id))
        per_rule: Dict[str, float] = {}
        for f in findings:
            per_rule[f.rule_id] = min(50.0, per_rule.get(f.rule_id, 0.0) + _SEVERITY_WEIGHT[f.severity])
        risk = min(100.0, sum(per_rule.values()))
        has_serious = any(f.severity in ("critical", "high") for f in findings)
        is_safe = analyzed and not has_serious and risk < 30.0
        vulnerabilities = [
            f"[{f.rule_id}][{f.severity}] line {f.line}: {f.title} — {f.evidence}"
            for f in findings if f.severity != "info"
        ]
        recommendations: List[str] = []
        for f in findings:
            rec = f.recommendation or _RULE_RECOMMENDATIONS.get(f.rule_id, "")
            if rec and rec not in recommendations:
                recommendations.append(rec)
        if not findings:
            recommendations = [
                "No issues found by static heuristics; this is not a proof of safety — "
                "get an independent audit before handling real value."
            ]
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
        stripped = _strip_comments_and_strings(code).strip()
        return stripped.startswith("(module") or bool(
            re.search(r"\(\s*module\b", stripped[:200])
        )

    def _audit_wat(self, code: str) -> Tuple[List[Finding], float]:
        model = _SourceModel(code)
        findings: List[Finding] = []
        src = model.stripped
        for m in re.finditer(r"\(\s*memory\b", src):
            close = _match_delim(src, m.start(), "(", ")")
            chunk = src[m.start() : close + 1] if close != -1 else src[m.start():]
            chunk = re.sub(r"\(\s*export\b[^)]*\)", " ", chunk)
            numbers = re.findall(r"\b\d+\b", chunk)
            if len(numbers) < 2:  # initial pages only, no maximum
                findings.append(self._finding(
                    model, "NUSA101", "WASM memory has no declared maximum", "low", m.start()))
        for m in re.finditer(r"\(\s*global\b[^)]*\(\s*export\b[^)]*\)\s*\(\s*mut\b", src):
            findings.append(self._finding(
                model, "NUSA102", "Mutable global is exported", "medium", m.start()))
        for m in re.finditer(r"\(\s*export\b[^)]*\(\s*global\b", src):
            findings.append(self._finding(
                model, "NUSA102", "Global is exported (check mutability)", "low", m.start()))
        return findings, 50.0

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
    }


def _is_hex_root(value: str) -> bool:
    if len(value) != 64:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def _extract_kv_writes(output: str) -> Dict[str, str]:
    writes: Dict[str, str] = {}
    trimmed = output.strip()
    if trimmed.startswith("kv:"):
        rest = trimmed[3:]
        if "=" in rest:
            key, val = rest.split("=", 1)
            key = key.strip()
            if key:
                writes[key] = val.strip()
        return writes
    if trimmed.startswith("{"):
        try:
            parsed = json.loads(trimmed)
        except json.JSONDecodeError:
            return writes
        if isinstance(parsed, dict) and isinstance(parsed.get("kv"), dict):
            for k, v in parsed["kv"].items():
                if k:
                    writes[str(k)] = v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))
    return writes


class RollupWatchdogAuditor:
    """Monitors L1 Optimistic Rollup batches and challenges anomalous state roots."""

    def __init__(self, client: NusaClient) -> None:
        self.client = client
        self._lock = threading.Lock()
        self.challenged_batches: Deque[Tuple[str, int]] = deque(
            maxlen=MAX_CHALLENGED_BATCHES
        )
        self._challenged_index: Set[Tuple[str, int]] = set()
        self.last_scan: Dict[str, Any] = {
            "scanned_at": 0,
            "rollups_checked": 0,
            "batches_checked": 0,
            "anomalies": [],
            "challenges": [],
            "error": None,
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
    ) -> Optional[Dict[str, Any]]:
        """Detect structural or deterministic state-root anomalies in an Optimistic batch."""
        if batch.get("finalized") or batch.get("reverted"):
            return None

        batch_id = int(batch.get("batch_id", 0))
        claimed_root = str(batch.get("state_root", "")).strip()
        prev_root = str(batch.get("prev_state_root", "")).strip() or prev_expected_root
        tx_count = int(batch.get("tx_count", 0))
        reasons: List[str] = []

        if not claimed_root or (tx_count > 0 and claimed_root == "genesis_root"):
            reasons.append("missing_or_unchanged_state_root")
        elif claimed_root != "genesis_root" and not _is_hex_root(claimed_root):
            reasons.append("malformed_non_hex_state_root")

        if prev_expected_root and prev_root != prev_expected_root:
            reasons.append(
                f"prev_state_root_mismatch(expected={prev_expected_root},got={prev_root})"
            )

        batch_txs = [
            tx
            for tx in (rollup.get("transactions") or [])
            if int(tx.get("batch_id", -1)) == batch_id
        ]
        if len(batch_txs) != tx_count:
            reasons.append(
                f"tx_count_mismatch(declared={tx_count},actual={len(batch_txs)})"
            )

        pre_snap = batch.get("pre_batch_state")
        if pre_snap is not None and len(batch_txs) == tx_count:
            try:
                recomputed = self._recompute_batch_root(prev_root, pre_snap, batch_txs)
            except BatchExecutionAnomaly as anomaly:
                reasons.append(anomaly.reason)
            else:
                if recomputed is not None and recomputed != claimed_root:
                    reasons.append(
                        f"deterministic_root_mismatch(expected={recomputed},claimed={claimed_root})"
                    )

        if not reasons:
            return None

        return {
            "rollup_id": rollup.get("rollup_id"),
            "batch_id": batch_id,
            "claimed_state_root": claimed_root,
            "prev_state_root": prev_root,
            "reasons": reasons,
        }

    def _recompute_batch_root(
        self,
        prev_root: str,
        pre_snap: Dict[str, Any],
        batch_txs: List[Dict[str, Any]],
    ) -> Optional[str]:
        balances: Dict[str, int] = {
            str(addr): int(amt)
            for addr, amt in (pre_snap.get("balances") or {}).items()
            if int(amt) > 0
        }
        storage: Dict[str, str] = {
            str(k): str(v) for k, v in (pre_snap.get("storage") or {}).items()
        }
        tx_outputs: List[Tuple[str, str]] = []

        for tx in batch_txs:
            tx_hash = str(tx.get("tx_hash", ""))
            from_addr = str(tx.get("from", ""))
            to_addr = str(tx.get("to", ""))
            value = int(tx.get("value", 0))
            data_bytes = bytes(int(b) for b in (tx.get("data") or []))
            exec_out = tx.get("execution_output")

            if value < 0:
                raise BatchExecutionAnomaly("negative_transfer_value_in_batch_tx")
            if value > 0:
                from_bal = balances.get(from_addr, 0)
                if value > from_bal:
                    raise BatchExecutionAnomaly(
                        f"insufficient_balance_in_batch_tx(from={from_addr},need={value},have={from_bal})"
                    )
                rem = from_bal - value
                if rem == 0:
                    balances.pop(from_addr, None)
                else:
                    balances[from_addr] = rem
                balances[to_addr] = balances.get(to_addr, 0) + value

            is_wasm = len(data_bytes) >= 4 and data_bytes[:4] == b"\x00asm"
            if is_wasm:
                if exec_out is None:
                    raise BatchExecutionAnomaly("missing_wasm_execution_output")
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
    ) -> Dict[str, Any]:
        # Monotonic dry_run: HTTP/callers may never disable client.dry_run=True.
        effective_dry_run = self.client.dry_run or bool(dry_run)
        target_ids: Optional[Set[str]] = None
        if rollup_ids is not None:
            target_ids = set()
            for rid in rollup_ids:
                sanitize_path_segment(rid, "rollup_id")
                target_ids.add(rid)

        rollups = self.client.list_rollups()
        anomalies: List[Dict[str, Any]] = []
        challenges: List[Dict[str, Any]] = []
        batches_checked = 0

        for rollup in rollups:
            if rollup.get("rollup_type") != "Optimistic" or not rollup.get("active", True):
                continue

            rollup_id = str(rollup.get("rollup_id", ""))
            if target_ids is not None and rollup_id not in target_ids:
                continue

            prev_expected_root = "genesis_root"
            for batch in rollup.get("batches") or []:
                if batch.get("reverted"):
                    continue
                batches_checked += 1
                anomaly = self.inspect_optimistic_batch(rollup, batch, prev_expected_root)
                prev_expected_root = str(batch.get("state_root", prev_expected_root))

                if anomaly is None:
                    continue

                anomalies.append(anomaly)
                key = (rollup_id, int(anomaly["batch_id"]))
                if self._is_challenged(key):
                    continue

                evidence = json.dumps(
                    {
                        "auditor": self.client.keypair.address,
                        "detected_at": int(time.time()),
                        **anomaly,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")

                challenge_res = self.client.submit_fraud_proof(
                    rollup_id=rollup_id,
                    batch_id=int(anomaly["batch_id"]),
                    proof_bytes=evidence,
                    dry_run=effective_dry_run,
                )
                if not challenge_res.get("dry_run") and challenge_res.get("success") is True:
                    self._mark_challenged(key)
                challenges.append(
                    {
                        "rollup_id": rollup_id,
                        "batch_id": int(anomaly["batch_id"]),
                        "result": challenge_res,
                    }
                )

        summary = {
            "scanned_at": int(time.time()),
            "dry_run": effective_dry_run,
            "rollups_checked": len(rollups),
            "batches_checked": batches_checked,
            "anomalies": anomalies,
            "challenges": challenges,
            "error": None,
        }
        with self._lock:
            self.last_scan = summary
        return summary


def _create_default_client() -> NusaClient:
    return NusaClient()


nusa_client = _create_default_client()
watchdog = RollupWatchdogAuditor(nusa_client)
_stop_event = threading.Event()


def _watchdog_loop(poll_secs: float) -> None:
    while not _stop_event.is_set():
        try:
            watchdog.scan_and_challenge()
        except Exception as exc:  # pragma: no cover - background resilience
            with watchdog._lock:
                watchdog.last_scan = {
                    "scanned_at": int(time.time()),
                    "rollups_checked": 0,
                    "batches_checked": 0,
                    "anomalies": [],
                    "challenges": [],
                    "error": str(exc),
                }
        _stop_event.wait(poll_secs)


if FastAPI is not None:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        poll_secs = float(os.getenv("AUDITOR_POLL_SECS", "15"))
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

    app = FastAPI(title="NUSA AI Auditor", version="0.3.0", lifespan=lifespan)
    app.add_middleware(ApiKeyAuthMiddleware, api_key_env="L3_API_KEY")
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=MAX_BODY_BYTES)

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "healthy",
            "service": "nusa-l3-auditor",
            "dry_run": nusa_client.dry_run,
        }

    @app.post("/audit")
    def audit(payload: AuditRequest) -> Dict[str, Any]:
        return audit_api(payload.contract_code, payload.address)

    @app.get("/rollups/status")
    def rollups_status() -> Dict[str, Any]:
        with watchdog._lock:
            return watchdog.last_scan

    @app.post("/rollups/scan")
    def rollups_scan(payload: Optional[ScanRequest] = None) -> Dict[str, Any]:
        try:
            return watchdog.scan_and_challenge(
                dry_run=payload.dry_run if payload is not None else None,
                rollup_ids=payload.rollup_ids if payload is not None else None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
else:  # pragma: no cover
    app = None


if __name__ == "__main__":
    if uvicorn is None or app is None:
        raise RuntimeError("fastapi and uvicorn are required to run the HTTP server")
    port = int(os.getenv("NUSA_AI_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
