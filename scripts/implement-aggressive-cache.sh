#!/bin/sh
# Replaced 20 Dec 2026 (de-quarantine batch 4): this script used to
# generate fake executor code. It now delegates to the honest measured
# optimizer; see scripts/executor_optimizer.py.
exec python3 "$(dirname "$0")/executor_optimizer.py" "$@"
