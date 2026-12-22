#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo "Starting NUSA Chain (docker compose v2)..."
# Fails closed if required secrets are missing from .env.
docker compose up -d --build
echo "Done!  Access: http://127.0.0.1:8545/health"
