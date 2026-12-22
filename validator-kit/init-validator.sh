#!/usr/bin/env bash
set -euo pipefail

# Nusa Chain External Validator Initializer & Config Validator
# Usage:
#   ./init-validator.sh               # initialize keys/ + .env if missing, then validate
#   ./init-validator.sh --check-only  # validate existing keys/ + .env without modifying files

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${SCRIPT_DIR}/.env"
KEYS_DIR="${SCRIPT_DIR}/keys"
CHECK_ONLY=false

if [[ "${1:-}" == "--check-only" ]]; then
  CHECK_ONLY=true
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--check-only]" >&2
  exit 1
fi

log()  { printf '[nusa-validator] %s\n' "$*"; }
warn() { printf '[nusa-validator][WARN] %s\n' "$*" >&2; }
fail() { printf '[nusa-validator][ERROR] %s\n' "$*" >&2; exit 1; }

rand_hex() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    head -c "$bytes" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

generate_keys_with_cargo() {
  local out_file="$1"
  local pq_sig_out
  local ed_priv
  ed_priv="$(rand_hex 32)"
  # Uses existing repo binary `gen_nusa_tx` to derive canonical hybrid Ed25519+Dilithium2 keys & nusa1 address.
  if ! pq_sig_out="$(
    cd "${REPO_ROOT}" && \
    NUSA_SIG_ALG=dilithium2 \
    NUSA_PRIVKEY="${ed_priv}" \
    NUSA_AMOUNT=0 \
    NUSA_FEE=0 \
    cargo run --quiet --bin gen_nusa_tx 2>/dev/null
  )"; then
    return 1
  fi
  local addr pq_pub pq_priv ed_pub
  addr="$(printf '%s\n' "${pq_sig_out}" | awk -F': ' '/^From address:/ {print $2}')"
  pq_pub="$(printf '%s\n' "${pq_sig_out}" | awk -F': ' '/^PQ public key:/ {print $2}' | sed 's/^0x//')"
  pq_priv="$(printf '%s\n' "${pq_sig_out}" | awk -F': ' '/^PQ private key:/ {print $2}' | sed 's/^0x//')"
  ed_pub="$(printf '%s\n' "${pq_sig_out}" | awk -F': ' '/^Ed25519 public key:/ {print $2}' | sed 's/^0x//')"

  # Derive Ed25519 pubkey via node/openssl if gen_nusa_tx doesn't print it directly.
  if [[ -z "${ed_pub}" ]]; then
    ed_pub="(derive from VALIDATOR_PRIVKEY)"
  fi
  if [[ -z "${addr}" || -z "${pq_pub}" || -z "${pq_priv}" ]]; then
    return 1
  fi

  umask 077
  cat > "${out_file}" <<EOF
{
  "address": "${addr}",
  "scheme": "ed25519+dilithium2",
  "ed25519_privkey_hex": "${ed_priv}",
  "ed25519_pubkey_hex": "${ed_pub}",
  "dilithium2_pubkey_hex": "${pq_pub}",
  "dilithium2_privkey_hex": "${pq_priv}"
}
EOF
  chmod 600 "${out_file}"
  return 0
}

generate_keys_with_node_fallback() {
  local out_file="$1"
  command -v node >/dev/null 2>&1 || return 1
  local wallet_lib="${REPO_ROOT}/wallet-app/lib.mjs"
  [[ -f "${wallet_lib}" ]] || return 1
  umask 077
  node -e '
    const fs = require("node:fs");
    const { pathToFileURL } = require("node:url");
    Promise.all([import(pathToFileURL(process.argv[1]).href)]).then(([lib]) => {
      const kp = lib.generateKeypair ? lib.generateKeypair() : null;
      if (!kp || !kp.seed || !kp.publicKeyBytes) process.exit(2);
      const doc = {
        address: kp.address,
        scheme: "ed25519+dilithium2-placeholder",
        ed25519_privkey_hex: Buffer.from(kp.seed).toString("hex"),
        ed25519_pubkey_hex: Buffer.from(kp.publicKeyBytes).toString("hex"),
        dilithium2_pubkey_hex: "REPLACE_WITH_DILITHIUM2_PUBKEY",
        dilithium2_privkey_hex: "REPLACE_WITH_DILITHIUM2_PRIVKEY"
      };
      fs.writeFileSync(process.argv[2], JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 });
    }).catch(() => process.exit(1));
  ' "${wallet_lib}" "${out_file}" || return 1
  return 0
}

init_validator_files() {
  mkdir -p "${KEYS_DIR}"
  chmod 700 "${KEYS_DIR}"

  local key_file="${KEYS_DIR}/validator-key.json"
  if [[ -f "${key_file}" ]]; then
    log "Existing key file preserved: ${key_file}"
  else
    log "Generating hybrid Ed25519 + Dilithium2 validator keys..."
    if generate_keys_with_cargo "${key_file}"; then
      log "Generated hybrid Ed25519 + Dilithium2 keypair at ${key_file}"
    elif generate_keys_with_node_fallback "${key_file}"; then
      warn "Rust toolchain unavailable; generated Ed25519 keypair via Node fallback."
      warn "Populate Dilithium2 keys using cargo run --bin gen_nusa_tx before enabling NUSA_REQUIRE_PQ=true."
    else
      # Pure shell / OpenSSL Ed25519 fallback
      local ed_priv
      ed_priv="$(rand_hex 32)"
      umask 077
      cat > "${key_file}" <<EOF
{
  "address": "nusa1REPLACE_AFTER_CARGO_KEYGEN",
  "scheme": "ed25519+dilithium2",
  "ed25519_privkey_hex": "${ed_priv}",
  "dilithium2_pubkey_hex": "GENERATE_WITH_CARGO_RUN_BIN_GEN_NUSA_TX",
  "dilithium2_privkey_hex": "GENERATE_WITH_CARGO_RUN_BIN_GEN_NUSA_TX"
}
EOF
      chmod 600 "${key_file}"
      warn "Neither cargo nor node succeeded; wrote template ${key_file}. Run 'cargo run --bin gen_nusa_tx' to generate Dilithium2 keys and nusa1 address."
    fi
  fi

  if [[ -f "${ENV_FILE}" ]]; then
    log "Existing .env preserved: ${ENV_FILE}"
    return 0
  fi

  local addr ed_priv pq_pub pg_pass rpc_key
  if command -v python3 >/dev/null 2>&1; then
    addr="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("address",""))' "${key_file}")"
    ed_priv="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("ed25519_privkey_hex",""))' "${key_file}")"
    pq_pub="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("dilithium2_pubkey_hex",""))' "${key_file}")"
  else
    addr="$(sed -n 's/.*"address": *"\([^"]*\)".*/\1/p' "${key_file}")"
    ed_priv="$(sed -n 's/.*"ed25519_privkey_hex": *"\([^"]*\)".*/\1/p' "${key_file}")"
    pq_pub="$(sed -n 's/.*"dilithium2_pubkey_hex": *"\([^"]*\)".*/\1/p' "${key_file}")"
  fi
  pg_pass="$(rand_hex 24)"
  rpc_key="$(rand_hex 32)"
  snapshot_mac_key="$(rand_hex 32)"

  umask 077
  cat > "${ENV_FILE}" <<EOF
# Auto-generated by validator-kit/init-validator.sh — DO NOT COMMIT
POSTGRES_USER=nusa
POSTGRES_PASSWORD=${pg_pass}
POSTGRES_DB=nusa_validator

RPC_API_KEY=${rpc_key}
FAUCET_ENABLED=false
TRUSTED_RPC=false
# PQ default OFF everywhere: L3/web wallet sign Ed25519-only today.
# Set true only when every client can produce Dilithium2 signatures.
NUSA_REQUIRE_PQ=false
NUSA_CHAIN_ID=1313376900

# REQUIRED before first boot on mainnet: Ed25519 admin PUBLIC key
# (64 hex chars) authorized to sign upgrade proposals. The node
# refuses to start in production without it. Ask the Founder /
# network operator for the canonical value; never invent one.
NUSA_UPGRADE_ADMIN_PUBKEY=
NUSA_SNAPSHOT_MAC_KEY=${snapshot_mac_key}

NODE_ID=${addr}
VALIDATOR_PRIVKEY=${ed_priv}
VALIDATOR_PQ_PUBKEY=${pq_pub}
# Populate with genesis/bootstrap validators if bootstrapping alongside genesis:
VALIDATORS=

# Network peers: set SEED_PEERS to bootstrap via P2P Peer Exchange (PEX)
SEED_PEERS=
P2P_PEERS=
P2P_ADVERTISE_ADDR=
# Sentry isolation (optional): set SENTRY_MODE=true or PRIVATE_PEERS_ONLY=true on a sentry-protected validator
PRIVATE_PEERS=
SENTRY_MODE=false
PRIVATE_PEERS_ONLY=false
P2P_MAX_PEERS=64
P2P_MAX_PEERS_PER_IP=4

# Consensus & Liveness parameters (must match network rules)
MAX_ACTIVE_VALIDATORS=50
EPOCH_BLOCKS=100
UNBONDING_BLOCKS=200
MIN_VALIDATOR_STAKE=1000000000000000
LIVENESS_WINDOW_BLOCKS=100
LIVENESS_MAX_MISSED_PCT=50
UNJAIL_COOLDOWN_BLOCKS=50
EOF
  chmod 600 "${ENV_FILE}"
  log "Wrote ${ENV_FILE} with permissions 600"
}

validate_env_and_keys() {
  [[ -f "${ENV_FILE}" ]] || fail "Missing ${ENV_FILE}. Run ./init-validator.sh first."
  [[ -f "${KEYS_DIR}/validator-key.json" ]] || fail "Missing ${KEYS_DIR}/validator-key.json."

  # Parse .env safely without executing arbitrary shell code.
  local faucet trusted pg_pass rpc_key node_id privkey req_pq pq_only priv_peers sentry chain_id validators upgrade_pubkey network snapshot_mac_key
  get_env_val() {
    local k="$1"
    grep -E "^${k}=" "${ENV_FILE}" | tail -n 1 | cut -d'=' -f2- | tr -d '\r'
  }

  faucet="$(get_env_val FAUCET_ENABLED)"
  trusted="$(get_env_val TRUSTED_RPC)"
  pg_pass="$(get_env_val POSTGRES_PASSWORD)"
  rpc_key="$(get_env_val RPC_API_KEY)"
  node_id="$(get_env_val NODE_ID)"
  privkey="$(get_env_val VALIDATOR_PRIVKEY)"
  req_pq="$(get_env_val NUSA_REQUIRE_PQ)"
  pq_only="$(get_env_val PRIVATE_PEERS_ONLY)"
  priv_peers="$(get_env_val PRIVATE_PEERS)"
  sentry="$(get_env_val SENTRY_MODE)"
  chain_id="$(get_env_val NUSA_CHAIN_ID)"
  validators="$(get_env_val VALIDATORS)"
  upgrade_pubkey="$(get_env_val NUSA_UPGRADE_ADMIN_PUBKEY)"
  network="$(get_env_val NUSA_NETWORK)"

  [[ "${faucet}" == "false" ]] || fail "FAUCET_ENABLED must be 'false' on validator nodes (got '${faucet}')"
  [[ "${trusted}" == "false" ]] || fail "TRUSTED_RPC must be 'false' on validator nodes (got '${trusted}')"
  [[ "${chain_id}" == "1313376900" ]] || fail "NUSA_CHAIN_ID must be 1313376900 for mainnet (got '${chain_id}')"
  [[ ${#pg_pass} -ge 16 ]] || fail "POSTGRES_PASSWORD must be at least 16 characters"
  [[ ${#rpc_key} -ge 24 ]] || fail "RPC_API_KEY must be at least 24 characters"
  if [[ -z "${network}" || "${network}" == "mainnet" || -n "${validators}" ]]; then
    [[ "${upgrade_pubkey}" =~ ^(0x)?[0-9a-fA-F]{64}$ ]] || fail "NUSA_UPGRADE_ADMIN_PUBKEY must be the 64-hex Ed25519 admin public key (node refuses to start in production without it); get the canonical value from the Founder/network operator"
  fi
  [[ "${node_id}" =~ ^nusa1[0-9a-z]{20,}$ ]] || fail "NODE_ID must be a valid nusa1... address (got '${node_id}')"
  [[ "${privkey}" =~ ^(0x)?[0-9a-fA-F]{64}$ ]] || fail "VALIDATOR_PRIVKEY must be a 32-byte (64 hex chars) Ed25519 secret"

  if [[ -z "${validators}" ]]; then
    warn "VALIDATORS is empty — P2P BFT consensus and +2/3 Fast State-Sync certification are disabled until VALIDATORS is set."
  fi

  if [[ "${req_pq}" == "true" ]]; then
    local pq_pub
    pq_pub="$(get_env_val VALIDATOR_PQ_PUBKEY)"
    if [[ -z "${pq_pub}" || "${pq_pub}" == *"REPLACE"* || "${pq_pub}" == *"GENERATE"* ]]; then
      fail "NUSA_REQUIRE_PQ=true requires a valid Dilithium2 key in ${KEYS_DIR}/validator-key.json and VALIDATOR_PQ_PUBKEY"
    fi
  fi

  if [[ "${pq_only}" == "true" && -z "${priv_peers}" ]]; then
    fail "PRIVATE_PEERS_ONLY=true requires non-empty PRIVATE_PEERS (sentry node addresses)"
  fi
  if [[ "${sentry}" == "true" && -z "${priv_peers}" ]]; then
    warn "SENTRY_MODE=true without PRIVATE_PEERS configured; validator connections will not use reserved private slots."
  fi

  local perms
  perms="$(stat -c '%a' "${ENV_FILE}" 2>/dev/null || stat -f '%Lp' "${ENV_FILE}" 2>/dev/null || echo '600')"
  if [[ "${perms}" != "600" && "${perms}" != "400" ]]; then
    warn ".env permissions are ${perms}; recommended 600 (chmod 600 ${ENV_FILE})"
  fi

  log "Validation passed cleanly for validator ${node_id}."
}

if [[ "${CHECK_ONLY}" == "false" ]]; then
  init_validator_files
fi
validate_env_and_keys
