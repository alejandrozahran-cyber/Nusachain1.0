#!/usr/bin/env python3
"""Static compose wiring test for the Go sidecar (batch 7).

No Docker in the dev VM, so this checks the compose contract
statically (live stack verification is labeled pending in
CHANGES-BATCH7): the nusa-go-sidecar service exists, builds from
l1-core, healthchecks /health, binds localhost only, and the Rust
node's GO_EVENT_URL defaults to it (with `off` still possible).
Also pins the executor-mode default to sequential.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
compose = (ROOT / "docker-compose.yml").read_text()
env_example = (ROOT / ".env.example").read_text()

CHECKS = [
    (r"^  nusa-go-sidecar:$", "sidecar service exists"),
    (r"context: \./l1-core", "sidecar builds from l1-core"),
    (r'wget.*http://localhost:8081/health', "sidecar healthcheck /health"),
    (r'"127\.0\.0\.1:8081:8081"', "sidecar port localhost-only"),
    (r'GO_EVENT_URL: "\$\{GO_EVENT_URL:-http://nusa-go-sidecar:8081\}"',
     "node GO_EVENT_URL defaults to sidecar"),
    (r'NUSA_EXECUTOR_MODE: "\$\{NUSA_EXECUTOR_MODE:-sequential\}"',
     "executor mode defaults sequential in compose"),
]

failures = []
for pattern, desc in CHECKS:
    if not re.search(pattern, compose, re.MULTILINE):
        failures.append(f"docker-compose.yml: missing {desc} ({pattern})")

if not re.search(r"^NUSA_EXECUTOR_MODE=sequential$", env_example, re.MULTILINE):
    failures.append(".env.example: NUSA_EXECUTOR_MODE=sequential missing")

# The sidecar must serve the module registry + health the compose
# healthcheck and node event push rely on.
main_go = (ROOT / "l1-core/cmd/nusa/main.go").read_text()
for route in ['"/v1/modules"', '"/v1/events/block_produced"',
              '"/v1/events/tx_applied"', '"/health"']:
    if route not in main_go:
        failures.append(f"l1-core main.go: route {route} missing")

if failures:
    print("FAIL compose sidecar wiring:")
    for f in failures:
        print(" -", f)
    sys.exit(1)
print("OK compose sidecar wiring (static; live Docker stack unverified)")
