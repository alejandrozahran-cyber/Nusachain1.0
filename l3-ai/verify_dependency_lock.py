"""Validate the explicit Linux amd64 CPython 3.11 dependency profile.

This deliberately accepts only the simple, fully pinned requirement syntax used
by this project. pip still resolves the complete metadata graph and verifies
the wheel bytes when installing with --require-hashes.
"""
from __future__ import annotations

import argparse
import platform
import re
import sys
from pathlib import Path

_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
_VERSION = r"[A-Za-z0-9][A-Za-z0-9_.+!-]*"
_PIN = rf"(?P<name>{_NAME})(?:\[(?P<extras>{_NAME}(?:,{_NAME})*)\])?==(?P<version>{_VERSION})"
_DIRECT = re.compile(_PIN)
_LOCK = re.compile(_PIN + r" --hash=sha256:[0-9a-f]{64}")


def normal_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_pins(text: str, *, locked: bool) -> dict[str, tuple[str, tuple[str, ...]]]:
    pins = {}
    rule = _LOCK if locked else _DIRECT
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = rule.fullmatch(line)
        if match is None:
            raise ValueError(f"invalid {'lock' if locked else 'requirement'} line {number}")
        name = normal_name(match["name"])
        extras = tuple(sorted(normal_name(x) for x in (match["extras"] or "").split(",") if x))
        if name in pins or len(extras) != len(set(extras)):
            raise ValueError(f"duplicate package or extra on line {number}")
        pins[name] = (match["version"], extras)
    if not pins:
        raise ValueError("empty dependency input")
    return pins


def validate_lock(requirements: str, lock: str) -> int:
    direct = read_pins(requirements, locked=False)
    pinned = read_pins(lock, locked=True)
    for name, expected in direct.items():
        if pinned.get(name) != expected:
            raise ValueError(f"direct dependency {name} is missing or differs in the lock")
    return len(pinned)


def check_runtime(system: str, machine: str, implementation: str, version: tuple[int, int]) -> None:
    if (system, machine, implementation, version) != ("Linux", "x86_64", "CPython", (3, 11)):
        raise ValueError("locked profile requires Linux x86_64 CPython 3.11")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-runtime", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    try:
        if args.check_runtime:
            check_runtime(platform.system(), platform.machine(), platform.python_implementation(), sys.version_info[:2])
        count = validate_lock(
            (root / "requirements.txt").read_text(encoding="utf-8"),
            (root / "requirements-linux-amd64-cp311.lock").read_text(encoding="utf-8"),
        )
    except (ValueError, OSError) as exc:
        raise SystemExit(f"L3 dependency profile refused: {exc}")
    print(f"L3 dependency profile: {count} fully hash-pinned distributions; direct pins match")


if __name__ == "__main__":
    main()
