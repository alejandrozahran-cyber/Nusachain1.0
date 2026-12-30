#!/usr/bin/env bash
set -euo pipefail
# Even an explicitly xtrace-invoked shell must not print seed material.
set +x

# ZaraX External Validator Initializer & Config Validator
# Usage:
#   ./init-validator.sh               # initialize keys/ + .env if missing, then validate
#   ./init-validator.sh --check-only  # validate existing keys/ + .env without rewriting either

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

# Check before *reading* private files. No symlink or non-regular files;
# never "repair" permissions in place or assume a failed stat is secure.
path_exists() { [[ -e "$1" || -L "$1" ]]; }
require_private_file() {
  local file="$1" perms
  [[ ! -L "${file}" && -f "${file}" ]] || fail "Expected a regular, non-symlink private file: ${file}"
  perms="$(stat -c '%a' "${file}" 2>/dev/null || stat -f '%Lp' "${file}" 2>/dev/null)" ||
    fail "Cannot determine permissions of ${file}"
  [[ "${perms}" == "600" || "${perms}" == "400" ]] ||
    fail "Private file permissions must be 600 or 400: ${file}"
}

require_key_dir() {
  [[ ! -L "${KEYS_DIR}" && -d "${KEYS_DIR}" ]] || fail "Expected a regular keys directory, not a symlink"
  local perms
  perms="$(stat -c '%a' "${KEYS_DIR}" 2>/dev/null || stat -f '%Lp' "${KEYS_DIR}" 2>/dev/null)" ||
    fail "Cannot determine keys directory permissions"
  [[ "${perms}" == "700" || "${perms}" == "500" ]] ||
    fail "keys directory permissions must be 700 or 500; existing files preserved"
}

run_key_tool() {
  command -v cargo >/dev/null 2>&1 || fail "Rust/cargo and full ZaraX checkout required for cryptographic key preflight"
  (cd "${REPO_ROOT}" && cargo run --quiet --locked --bin gen_nusa_tx -- "$@")
}

json_field() {
  # Strict JSON; no evaluation or source of key files. Results are used
  # locally inside the script. Never log the extracted private field.
  python3 -c 'import json,sys; value=json.load(open(sys.argv[1]))[sys.argv[2]]; assert isinstance(value,str); print(value)' "$1" "$2"
}

manifest_public_identity() {
  local file="$1"
  require_private_file "${file}"
  if grep -qE 'REPLACE|GENERATE_WITH|placeholder' "${file}"; then
    fail "validator-key.json contains placeholder key material; existing file preserved"
  fi
  # Actual Rust shared Ed25519/ML-DSA public derivation; stdin is private,
  # stdout contains only public addresses and a legacy-format marker.
  run_key_tool --check-validator-key < "${file}" ||
    fail "Validator key cryptographic preflight failed; existing keys preserved"
}

identity_field() {
  printf '%s\n' "$1" | awk -v prefix="$2: " 'index($0,prefix)==1 { print substr($0,length(prefix)+1) }'
}

# All temporary material lives in a securely-created directory on the
# same filesystem as the final destination. A hard-link publish is
# atomic/no-clobber (-T prevents a symlink/directory target being followed).
# Only this invocation's temporary directory is cleaned; never rm a
# destination key or a legacy .env, including on failures or races.
generate_keys_with_cargo() (
  umask 077
  local out_file="$1" scratch key_out manifest
  scratch="$(mktemp -d "${KEYS_DIR}/.keygen.XXXXXX")" || return 1
  trap 'rm -rf -- "${scratch}"' EXIT
  key_out="${scratch}/key.env"
  manifest="${scratch}/validator.json"
  # Generate fresh independent key material only for a fresh kit. Never
  # consume inherited wallet credentials or an inherited output path.
  (
    unset NUSA_PRIVKEY NUSA_PQ_PRIVKEY NUSA_PQ_PUBKEY NUSA_PQ_SCHEME NUSA_TO NUSA_MEMO NUSA_CHAIN_ID NUSA_SEQUENCE
    export NUSA_SIG_ALG=ml-dsa-44 NUSA_KEY_OUT="${key_out}" NUSA_PRINT_PRIVATE_KEY=false NUSA_AMOUNT=0 NUSA_FEE=0
    run_key_tool
  ) >/dev/null || return 1
  require_private_file "${key_out}"
  # Parse the complete, fresh recovery export without sourcing it.
  python3 - "${key_out}" "${manifest}" <<'PY_KEY'
import json, sys, os
from pathlib import Path
fields = {}
for line in Path(sys.argv[1]).read_text().splitlines():
    name, value = line.split("=", 1)
    if name in fields:
        raise SystemExit("Duplicate recovery export field")
    fields[name] = value
if fields.get("NUSA_SIG_ALG") != "ml-dsa-44" or fields.get("NUSA_PQ_SCHEME") != "ml-dsa-44":
    raise SystemExit("Wrong recovery export scheme")
def raw(name):
    return fields[name].removeprefix("0x")
manifest = {
    "consensus_address": fields["NUSA_ED25519_ADDRESS"],
    "hybrid_account_address": fields["NUSA_HYBRID_ADDRESS"],
    "scheme": "ed25519+ml-dsa-44",
    "ed25519_privkey_hex": raw("NUSA_PRIVKEY"),
    "ed25519_pubkey_hex": raw("NUSA_ED25519_PUBKEY"),
    "mldsa44_pubkey_hex": raw("NUSA_PQ_PUBKEY"),
    "mldsa44_seed_hex": raw("NUSA_PQ_PRIVKEY"),
}
fd = os.open(sys.argv[2], os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump(manifest, out, indent=2)
    out.write("\n")
PY_KEY
  # Validate both keys and both address commitments before publication.
  manifest_public_identity "${manifest}" >/dev/null || return 1
  ln -T -- "${manifest}" "${out_file}" || return 1
)

init_validator_files() (
  umask 077
  local key_file="${KEYS_DIR}/validator-key.json"
  if path_exists "${ENV_FILE}"; then
    require_private_file "${ENV_FILE}"
    # A missing key alongside an existing env is not permission to
    # generate a different identity. Restore the existing backup first.
    path_exists "${key_file}" || fail "Existing .env but missing validator key; restore your backup, no new identity generated"
  fi
  if path_exists "${KEYS_DIR}"; then
    require_key_dir
  else
    mkdir -m 700 -- "${KEYS_DIR}"
  fi
  if path_exists "${key_file}"; then
    require_private_file "${key_file}"
    log "Existing key file preserved: ${key_file}"
  else
    log "Generating fresh hybrid account keys (BFT consensus remains Ed25519)..."
    generate_keys_with_cargo "${key_file}" ||
      fail "Hybrid key generation failed; existing keys preserved. Run from a full ZaraX checkout with Rust and Python 3."
    log "Generated key manifest at ${key_file}"
  fi

  if path_exists "${ENV_FILE}"; then
    log "Existing .env preserved: ${ENV_FILE}"
    return 0
  fi

  # Existing manifests, including recognized legacy format, are read
  # without modification. Derive the *consensus* Ed address for NODE_ID.
  local identity addr ed_priv pq_pub pg_pass rpc_key snapshot_mac_key temp_env
  identity="$(manifest_public_identity "${key_file}")"
  addr="$(identity_field "${identity}" "Consensus address")"
  [[ "${addr}" =~ ^nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$ ]] ||
    fail "Key preflight did not return a canonical consensus address"
  ed_priv="$(json_field "${key_file}" ed25519_privkey_hex)"
  pq_pub="$(json_field "${key_file}" mldsa44_pubkey_hex)"
  pg_pass="$(rand_hex 24)"
  rpc_key="$(rand_hex 32)"
  snapshot_mac_key="$(rand_hex 32)"

  temp_env="$(mktemp "${SCRIPT_DIR}/.env-new.XXXXXX")"
  trap 'rm -f -- "${temp_env}"' EXIT
  cat > "${temp_env}" <<EOF
# Auto-generated by validator-kit/init-validator.sh — DO NOT COMMIT
POSTGRES_USER=nusa
POSTGRES_PASSWORD=${pg_pass}
POSTGRES_DB=nusa_validator

RPC_API_KEY=${rpc_key}
FAUCET_ENABLED=false
TRUSTED_RPC=false
# PQ default OFF: BFT remains Ed25519 and client migration is incomplete.
# This kit's preflight refuses true until a reviewed protocol activation.
NUSA_REQUIRE_PQ=false
# Use testnet + 1313376901 together on a separate fresh checkout/project.
NUSA_NETWORK=mainnet
NUSA_CHAIN_ID=1313376900

# REQUIRED before first boot on mainnet: Ed25519 admin PUBLIC key
# (64 hex chars) authorized to sign upgrade proposals. The node
# refuses to start in production without it. Ask the Founder /
# network operator for the canonical value; never invent one.
NUSA_UPGRADE_ADMIN_PUBKEY=
NUSA_SNAPSHOT_MAC_KEY=${snapshot_mac_key}
# For testnet use the agreed test-only genesis hash, not a local guess.
NUSA_GENESIS_HASH=
# Required in production/testnet. Public addresses only; never share seeds.
NUSA_DEV_FUND_MULTISIG_SIGNERS=
NUSA_DEV_FUND_MULTISIG_THRESHOLD=3
NUSA_FOUNDER_MULTISIG_SIGNERS=
NUSA_FOUNDER_MULTISIG_THRESHOLD=3
NUSA_COMMUNITY_MULTISIG_SIGNERS=
NUSA_COMMUNITY_MULTISIG_THRESHOLD=3
NUSA_FOUNDER_ADDRESS=

# NODE_ID and VALIDATORS use the current Ed25519 consensus addresses,
# not hybrid account addresses. PQ public metadata is not a BFT key.
NODE_ID=${addr}
VALIDATOR_PRIVKEY=${ed_priv}
VALIDATOR_PQ_PUBKEY=${pq_pub}
# Mainnet/testnet: at least four distinct canonical Ed25519 consensus addresses:
VALIDATORS=

# Network peers: IP:port or hostname:port (resolved at node startup).
# Planned validator.zahran.live:30303 is NOT live; leave empty until verified.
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
  ln -T -- "${temp_env}" "${ENV_FILE}" ||
    fail "Could not publish .env without replacing an existing file"
  log "Wrote ${ENV_FILE} with permissions 600"
)

validate_env_and_keys() {
  require_key_dir
  require_private_file "${ENV_FILE}"
  require_private_file "${KEYS_DIR}/validator-key.json"

  # Validate a deliberately narrow literal dotenv subset, and check for
  # shell inputs that would override the checked file in Compose. Read
  # the file once; never source it or print a value in diagnostics.
  local checked_env
  checked_env="$(python3 - "${ENV_FILE}" "${SCRIPT_DIR}/docker-compose.validator.yml" <<'PY_ENV'
import os
import re
import sys
from pathlib import Path

def refuse(message):
    raise SystemExit(message)

try:
    with open(sys.argv[1], "rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        refuse("Validator .env exceeds the preflight size budget")
    text = raw.decode("utf-8")
    compose = Path(sys.argv[2]).read_text(encoding="utf-8")
except (OSError, UnicodeError):
    refuse("Cannot read validator .env or Compose template")

fields = {}
for index, line in enumerate(text.split("\n"), 1):
    if line.endswith("\r"):
        line = line[:-1]  # ordinary CRLF, never embedded controls
    if any(ord(c) < 32 and c != "\t" for c in line) or "\x7f" in line:
        refuse(f"Control character in validator .env at line {index}")
    if not line.strip() or line.lstrip().startswith("#"):
        continue
    match = re.fullmatch(r"([A-Z][A-Z0-9_]*)=(.*)", line)
    if match is None:
        refuse(f"Unsupported validator .env assignment at line {index}; use literal KEY=value")
    key, value = match.groups()
    if key in fields:
        refuse(f"Duplicate validator .env key at line {index}: {key}")
    if key.startswith("COMPOSE_"):
        refuse(f"Compose control key is not permitted in validator .env: {key}")
    if value != value.strip() or any(ord(c) < 32 or ord(c) > 126 for c in value) or any(c in value for c in "$#\"'\\"):
        refuse(f"Ambiguous dotenv value at line {index}: {key}; use a literal unquoted value")
    fields[key] = value

# Compose interpolation reads exported shell variables before .env.
# Derive the list from this kit's checked template, not a stale hand list.
interpolated = {a or b for a, b in re.findall(r"(?<!\$)\$(?:\{([A-Z][A-Z0-9_]*)|([A-Z][A-Z0-9_]*))", compose)}
controls = {"COMPOSE_ENV_FILES", "COMPOSE_DISABLE_ENV_FILE", "COMPOSE_FILE"}
for key in sorted(interpolated | controls):
    if key in os.environ:
        refuse(f"Exported {key} can override validator .env; unset it before preflight and Compose")
# The template embeds these values directly into a PostgreSQL URI and
# user/database names into a shell healthcheck. Use generated/URI-safe
# literals instead of guessing at quoting or percent-encoding.
for key in ("POSTGRES_USER", "POSTGRES_DB"):
    if fields.get(key) and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", fields[key]):
        refuse(f"{key} must be a literal identifier")
if fields.get("POSTGRES_PASSWORD") and not re.fullmatch(r"[A-Za-z0-9._~-]+", fields["POSTGRES_PASSWORD"]):
    refuse("POSTGRES_PASSWORD must contain only URI-unreserved characters")

# Captured by Bash; never emitted to the terminal.
for key, value in fields.items():
    print(f"{key}={value}")
PY_ENV
  )" || fail "Validator .env preflight failed; existing files preserved"

  local faucet trusted pg_pass rpc_key node_id privkey req_pq pq_only priv_peers sentry chain_id validators upgrade_pubkey network snapshot_mac_key
  get_env_val() {
    local k="$1"
    # Missing optional entries are empty, not a set -e/pipefail exit.
    printf '%s\n' "${checked_env}" | awk -v key="${k}" 'index($0, key "=") == 1 { print substr($0, length(key) + 2) }'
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
  snapshot_mac_key="$(get_env_val NUSA_SNAPSHOT_MAC_KEY)"

  [[ "${faucet}" == "false" ]] || fail "FAUCET_ENABLED must be 'false' on validator nodes"
  [[ "${trusted}" == "false" ]] || fail "TRUSTED_RPC must be 'false' on validator nodes"
  [[ ${#pg_pass} -ge 16 ]] || fail "POSTGRES_PASSWORD must be at least 16 characters"
  [[ ${#rpc_key} -ge 24 ]] || fail "RPC_API_KEY must be at least 24 characters"
  local production_flag production=false
  production_flag="$(get_env_val NUSA_PRODUCTION || true)"
  network="$(printf '%s' "${network}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]')"
  production_flag="$(printf '%s' "${production_flag}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]')"
  # Match the runtime boot guard and do not certify malformed optional
  # genesis identifiers or a misspelled production marker.
  case "${production_flag}" in
    ""|false|0|true|1) ;;
    *) fail "NUSA_PRODUCTION must be empty, false, 0, true or 1" ;;
  esac
  local genesis_hash
  genesis_hash="$(get_env_val NUSA_GENESIS_HASH)"
  if [[ -n "${genesis_hash}" && ! "${genesis_hash}" =~ ^0x[0-9a-f]{64}$ ]]; then
    fail "NUSA_GENESIS_HASH must be 0x followed by 64 lowercase hexadecimal digits"
  fi
  case "${network}" in
    ""|mainnet)
      [[ "${chain_id}" == "1313376900" ]] || fail "NUSA_NETWORK=mainnet requires NUSA_CHAIN_ID=1313376900"
      ;;
    testnet)
      [[ "${chain_id}" == "1313376901" ]] || fail "NUSA_NETWORK=testnet requires NUSA_CHAIN_ID=1313376901"
      [[ -n "${genesis_hash}" ]] || fail "NUSA_GENESIS_HASH must be the agreed 0x-prefixed testnet hash"
      ;;
    dev)
      [[ "${chain_id}" == "1313376900" || "${chain_id}" == "1313376901" ]] || fail "dev requires an existing canonical chain ID; isolate its state"
      ;;
    *)
      fail "NUSA_NETWORK must be mainnet, testnet or dev"
      ;;
  esac
  [[ "${snapshot_mac_key}" =~ ^[0-9a-fA-F]{64}$ ]] || fail "NUSA_SNAPSHOT_MAC_KEY must be an independent random 32-byte hex key (do not share it with peers)"
  if [[ -z "${network}" || "${network}" == "mainnet" || "${network}" == "testnet" ||
        "${production_flag}" == "true" || "${production_flag}" == "1" ]]; then
    production=true
  fi
  if [[ "${production}" == "true" || -n "${validators}" ]]; then
    [[ "${upgrade_pubkey}" =~ ^(0x)?[0-9a-fA-F]{64}$ ]] || fail "NUSA_UPGRADE_ADMIN_PUBKEY must be the 64-hex Ed25519 admin public key (node refuses to start in production without it); get the canonical value from the Founder/network operator"
  fi
  [[ "${node_id}" =~ ^nusa1[0-9a-z]{20,}$ ]] || fail "NODE_ID must be a valid nusa1... address"
  [[ "${privkey}" =~ ^(0x)?[0-9a-fA-F]{64}$ ]] || fail "VALIDATOR_PRIVKEY must be a 32-byte (64 hex chars) Ed25519 secret"

  if [[ "${production}" == "true" ]]; then
    local -a genesis_addrs=()
    local -A seen_addrs=()
    local validator_addr count=0
    IFS=',' read -r -a genesis_addrs <<< "${validators}"
    for validator_addr in "${genesis_addrs[@]}"; do
      validator_addr="$(printf '%s' "${validator_addr}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
      [[ -n "${validator_addr}" ]] || continue
      [[ "${validator_addr}" =~ ^nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$ ]] || fail "VALIDATORS must contain canonical nusa1 addresses"
      [[ -z "${seen_addrs[${validator_addr}]:-}" ]] || fail "VALIDATORS contains a duplicate address"
      seen_addrs["${validator_addr}"]=1
      count=$((count + 1))
    done
    [[ "${count}" -ge 4 ]] || fail "VALIDATORS must contain at least four distinct genesis validator addresses for production"
    # This shell preflight checks syntax and uniqueness only. Rust startup
    # validates the Bech32 checksum, canonical encoding and configured cap.
    local prefix signer_list threshold signer signer_count founder
    local -a vesting_addrs=()
    local -A vesting_seen=()
    for prefix in NUSA_DEV_FUND_MULTISIG NUSA_FOUNDER_MULTISIG NUSA_COMMUNITY_MULTISIG; do
      signer_list="$(get_env_val "${prefix}_SIGNERS")"
      threshold="$(get_env_val "${prefix}_THRESHOLD")"
      threshold="${threshold:-3}"
      [[ "${threshold}" =~ ^[1-9][0-9]{0,2}$ ]] && (( threshold >= 2 && threshold <= 128 )) || fail "${prefix}_THRESHOLD must be 2..128"
      vesting_seen=()
      vesting_addrs=()
      signer_count=0
      IFS=',' read -r -a vesting_addrs <<< "${signer_list}"
      for signer in "${vesting_addrs[@]}"; do
        signer="$(printf '%s' "${signer}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [[ -n "${signer}" ]] || continue
        [[ "${signer}" =~ ^nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$ ]] || fail "${prefix}_SIGNERS must contain canonical nusa1 addresses"
        [[ -z "${vesting_seen[${signer}]:-}" ]] || fail "${prefix}_SIGNERS contains a duplicate"
        vesting_seen["${signer}"]=1
        signer_count=$((signer_count + 1))
      done
      (( signer_count >= threshold )) || fail "${prefix}_SIGNERS requires at least ${threshold} distinct addresses"
    done
    founder="$(get_env_val NUSA_FOUNDER_ADDRESS)"
    [[ "${founder}" =~ ^nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$ ]] || fail "NUSA_FOUNDER_ADDRESS must be the agreed canonical address"
  elif [[ -z "${validators}" ]]; then
    warn "VALIDATORS is empty — local development only; BFT and quorum state-sync are disabled."
  fi

  # The runtime flag governs native/module signatures, NOT BFT.
  # Ed-only validator operations and historical replay can fail under it.
  # This kit must never certify PQ activation before protocol migration.
  req_pq="$(printf '%s' "${req_pq}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]')"
  case "${req_pq}" in
    ""|false) ;;
    true) fail "NUSA_REQUIRE_PQ=true is not supported by the current classical consensus validator kit; separate reviewed activation is required" ;;
    *) fail "NUSA_REQUIRE_PQ must be false or true (no silent fallback)" ;;
  esac

  # Runtime recognizes numeric and case-insensitive true aliases. Validate
  # intent here instead of silently certifying a misspelled isolation flag.
  pq_only="${pq_only,,}"
  sentry="${sentry,,}"
  case "${pq_only}" in
    ""|false|0|true|1) ;;
    *) fail "PRIVATE_PEERS_ONLY must be empty, false, 0, true or 1" ;;
  esac
  case "${sentry}" in
    ""|false|0|true|1) ;;
    *) fail "SENTRY_MODE must be empty, false, 0, true or 1" ;;
  esac
  local configured_private_peers
  configured_private_peers="${priv_peers//[[:space:],]/}"
  if [[ ( "${pq_only}" == "true" || "${pq_only}" == "1" ) && -z "${configured_private_peers}" ]]; then
    fail "PRIVATE_PEERS_ONLY=true requires non-empty PRIVATE_PEERS (sentry node addresses)"
  fi
  if [[ ( "${sentry}" == "true" || "${sentry}" == "1" ) && -z "${configured_private_peers}" ]]; then
    warn "SENTRY_MODE=true without PRIVATE_PEERS configured; validator connections will not use reserved private slots."
  fi

  # Cryptographic identity, not merely matching hex lengths.
  local key_file="${KEYS_DIR}/validator-key.json"
  local identity consensus_addr hybrid_addr legacy_manifest key_ed_priv key_pq_pub env_pq_pub seed_peers
  identity="$(manifest_public_identity "${key_file}")"
  consensus_addr="$(identity_field "${identity}" "Consensus address")"
  hybrid_addr="$(identity_field "${identity}" "Hybrid account address")"
  legacy_manifest="$(identity_field "${identity}" "Legacy manifest")"
  [[ "${consensus_addr}" =~ ^nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$ &&
     "${hybrid_addr}" =~ ^nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$ &&
     "${consensus_addr}" != "${hybrid_addr}" ]] || fail "Cryptographic preflight returned invalid or ambiguous addresses"
  if [[ "${legacy_manifest}" == "true" ]]; then
    warn "Legacy manifest address means the hybrid account, not BFT consensus; manifest preserved"
  elif [[ "${legacy_manifest}" != "false" ]]; then
    fail "Invalid key preflight response"
  fi
  [[ "${node_id}" == "${consensus_addr}" ]] ||
    fail "NODE_ID must equal the derived Ed25519 consensus address ${consensus_addr}; backup .env before editing. Hybrid account ${hybrid_addr} cannot sign BFT votes"
  local -a configured_validators=()
  local configured_validator
  IFS=',' read -r -a configured_validators <<< "${validators}"
  for configured_validator in "${configured_validators[@]}"; do
    configured_validator="$(printf '%s' "${configured_validator}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ "${configured_validator}" != "${hybrid_addr}" ]] ||
      fail "VALIDATORS contains the local hybrid account instead of the Ed25519 consensus address; coordinate the network validator list, do not change it unilaterally"
  done
  key_ed_priv="$(json_field "${key_file}" ed25519_privkey_hex)"
  key_pq_pub="$(json_field "${key_file}" mldsa44_pubkey_hex)"
  env_pq_pub="$(get_env_val VALIDATOR_PQ_PUBKEY)"
  privkey="${privkey,,}"
  [[ "${key_ed_priv,,}" == "${privkey#0x}" ]] ||
    fail "validator-key.json Ed25519 seed does not match VALIDATOR_PRIVKEY in .env"
  if [[ -n "${env_pq_pub}" && "${env_pq_pub,,}" != "${key_pq_pub,,}" ]]; then
    fail "VALIDATOR_PQ_PUBKEY in .env does not match validator-key.json"
  fi
  seed_peers="$(get_env_val SEED_PEERS)"
  if [[ "${seed_peers}" == *"nusa.network"* || "${seed_peers}" == *"example"* || "${seed_peers}" == *"REPLACE"* ]]; then
    fail "SEED_PEERS contains a placeholder host; set real operator-supplied seed peers (no public ZaraX seed is live yet)"
  fi
  if [[ -z "${seed_peers}" ]]; then
    warn "SEED_PEERS is empty — no public ZaraX seed is live yet; set operator-supplied peers before joining a network."
  fi
  log "Consensus address (Ed25519): ${consensus_addr}"
  log "Hybrid account address (not BFT identity): ${hybrid_addr}"
  log "Validation passed cleanly for validator ${node_id}."
}

command -v python3 >/dev/null 2>&1 || fail "Python 3 required for strict JSON key manifest handling"
if [[ "${CHECK_ONLY}" == "false" ]]; then
  init_validator_files
fi
validate_env_and_keys
