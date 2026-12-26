#!/usr/bin/env python3
"""PQ default consistency test (audit v2, batch 5).

Policy: NUSA_REQUIRE_PQ defaults to OFF everywhere — node code,
compose stacks, validator kit, and env examples. L3 and the web
wallet sign Ed25519-only today; requiring PQ in the official stack
would silently reject them. Enabling PQ is an explicit operator
choice for when every client can produce ML-DSA-44 signatures.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (file, regex that must match, description)
CHECKS = [
    ("src/core/nusa_tx.rs",
     r'pub fn resolve_require_pq\(raw: Option<&str>\) -> bool \{\s*raw\.map\(\|v\| v\.trim\(\)\.eq_ignore_ascii_case\("true"\)\)\s*\.unwrap_or\(false\)\s*\}',
     "node PQ resolver defaults to false"),
    ("src/core/nusa_tx.rs",
     r'resolve_require_pq\(std::env::var\("NUSA_REQUIRE_PQ"\)\.ok\(\)\.as_deref\(\)\)',
     "node uses the PQ resolver"),
    (".env.example", r"^NUSA_REQUIRE_PQ=false$", ".env.example"),
    ("deploy/vps/.env.mainnet.example", r"^NUSA_REQUIRE_PQ=false$",
     "deploy env example"),
    ("docker-compose.yml", r'NUSA_REQUIRE_PQ: "\$\{NUSA_REQUIRE_PQ:-false\}"',
     "docker-compose"),
    ("validator-kit/docker-compose.validator.yml",
     r'NUSA_REQUIRE_PQ: "\$\{NUSA_REQUIRE_PQ:-false\}"',
     "validator-kit compose"),
    ("validator-kit/init-validator.sh", r"^NUSA_REQUIRE_PQ=false$",
     "validator-kit init script"),
]

# No config surface may default PQ to true.
FORBIDDEN = [
    (".env.example", r"^NUSA_REQUIRE_PQ=true$"),
    ("deploy/vps/.env.mainnet.example", r"^NUSA_REQUIRE_PQ=true$"),
    ("docker-compose.yml", r"NUSA_REQUIRE_PQ:.*:-true"),
    ("validator-kit/docker-compose.validator.yml", r"NUSA_REQUIRE_PQ:.*:-true"),
    ("validator-kit/init-validator.sh", r"^NUSA_REQUIRE_PQ=true$"),
]


def main() -> int:
    failures = []
    for rel, pattern, desc in CHECKS:
        text = (ROOT / rel).read_text()
        if not re.search(pattern, text, re.M):
            failures.append(f"{desc} ({rel}): PQ default is not OFF")
    for rel, pattern in FORBIDDEN:
        text = (ROOT / rel).read_text()
        if re.search(pattern, text, re.M):
            failures.append(f"{rel}: PQ default true found, must be OFF")
    # The classical L3 services must explicitly inherit the node's policy.
    # Split only at the top-level service declarations; this test is about
    # the known, fixed compose file rather than arbitrary YAML parsing.
    compose = (ROOT / "docker-compose.yml").read_text()
    for name in ("nusa-l3-ai", "nusa-trading-bot"):
        match = re.search(r"^  " + re.escape(name) + r":\s*\n(.*?)(?=^  [\w-]+:|^\w|\Z)",
                          compose, re.M | re.S)
        if not match or not re.search(r'^      NUSA_REQUIRE_PQ: "\$\{NUSA_REQUIRE_PQ:-false\}"$',
                                      match.group(1), re.M):
            failures.append(f"{name}: node PQ policy must reach classical client")
    if failures:
        print("PQ DEFAULT INCONSISTENT:")
        for f in failures:
            print(" -", f)
        return 1
    print("PQ defaults consistent: OFF in code, compose, validator kit, env examples")
    return 0


if __name__ == "__main__":
    sys.exit(main())
