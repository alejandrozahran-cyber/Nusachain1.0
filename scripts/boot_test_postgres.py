#!/usr/bin/env python3
"""Boot + restart-persistence test for the nusa-node binary on Postgres.

What it proves (against a scratch database):
  1. The node boots with DATABASE_URL pointing at a real Postgres
     (WorldState::new() has no in-memory fallback; it panics without
     DATABASE_URL, so this is the only way the binary runs).
  2. GET /health answers; a dev-faucet credit lands, a signed native
     Ed25519 transfer (nusa_sendRawTx) is accepted, and a block is
     produced via POST /v1/control/produce_block (the producer does
     not make empty blocks, so a real tx must be in the mempool).
  3. After the node process is stopped and restarted against the
     SAME database, the height does not go backwards, the block at
     the pre-restart height keeps its exact hash, balances are
     intact, and a second transfer produces a new block (production
     resumes from the persisted tip).

Optionally (--governance-test) it also runs the ignored governance
escrow integration test against the same scratch database.
--pg-integration-tests (batch 12B, what CI runs) runs every ignored
Postgres integration test except the latency benchmark, one cargo
invocation per test so they execute sequentially against the shared
scratch database (they mutate replicated state / set env vars):
pg_ambient_tx_atomicity_and_sequence_reset,
pg_snapshot_restore_round_trip,
pg_governance_cancel_refunds_escrow_proposer_only, and
pg_batch11_supply_and_snapshot_mac_restart (last: it imports a
snapshot, replacing replicated tables with the exported contents).
  NUSA_TEST_DATABASE_URL=... cargo test --locked pg_governance_cancel \
      -- --ignored --nocapture

Postgres source, in order:
  a. --database-url / $DATABASE_URL: an existing scratch database
     (this is what CI uses, with a postgres service container).
     Refused for non-local hosts unless --allow-remote-db, because
     the test writes blocks and faucet credits.
  b. The `pgserver` pip package (bundled user-space Postgres):
         pip install pgserver
  c. System initdb/pg_ctl on PATH or /usr/lib/postgresql/*/bin
     (a throwaway cluster is created in a temp dir; note initdb
     refuses to run as root).
  d. None of the above: prints BLOCKED with the reason and exits 2.
     It never reports a fake pass.

Exit codes: 0 = pass, 1 = test failure, 2 = blocked (missing
Postgres or node binary). Stdlib only; pgserver is optional.

Usage:
  cargo build --locked --bin nusa-node
  python3 scripts/boot_test_postgres.py [--governance-test] [--keep]
  DATABASE_URL=postgres://... python3 scripts/boot_test_postgres.py
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
# Sender: the published dev keypair from web3-client/test.mjs /
# wallet-app/test.mjs (seed = 32 bytes of 0x01). Test-only key, it
# must never hold real funds. Recipient is derived from seed 0x02
# the same way (address = bech32("nusa", blake3(pubkey)[0..20])),
# see _derive_address below; the sender derivation is asserted
# against the published address in _signer_self_check.
DEV_SEED = bytes([1]) * 32
DEV_SENDER = "nusa1sdtp4kee3lv8lrn7mqe3hle0ew29wv7ve8g7mx"
RECIPIENT_SEED = bytes([2]) * 32
CHAIN_ID = 1313376900  # src/rpc/server.rs CHAIN_ID / wallet-app DEFAULT_CHAIN_ID
FAUCET_AMOUNT = 5_000_000_000_000  # 5 ZRAX, under the 10 ZRAX faucet cap
TX_AMOUNT = 10_000
TX_FEE = 1_000
API_KEY = "boot-test-scratch-key"  # local scratch node only
PUBLIC_API_KEY = "boot-test-scratch-public-key"
SERVICE_API_KEY = "boot-test-scratch-service-key"
WATCHDOG_API_KEY = "boot-test-scratch-watchdog-key"
WALLET_ORIGIN = "https://wallet.scratch.invalid"
MAX_TEST_RESPONSE = 32 * 1024 * 1024


def log(msg: str) -> None:
    print(f"[boot-test] {msg}", flush=True)


class Blocked(Exception):
    """Environment cannot run the test (exit 2, not a failure)."""


class Failure(Exception):
    """The node/database did something wrong (exit 1)."""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ------------------------------------------------- native tx signing
# Pure-Python Ed25519 (RFC 8032 reference maths) + single-chunk
# BLAKE3, just enough to build one native v1 transfer exactly as
# wallet-app/lib.mjs buildSignedTx does:
#   unsigned = [1][chain_id u32be][sequence u64be][fee u128be]
#              [amount u128be][to 20 bytes][pubkey 32 bytes]
#              [memo_len u16be][memo]
#   raw = unsigned || ed25519_sign(blake3(unsigned))
# Correctness is not assumed: _signer_self_check() reproduces the
# published web3-client/test.mjs vector byte-for-byte before any tx
# is submitted, and fails the test loudly if it cannot.

def _blake3_single_chunk(data: bytes) -> bytes:
    assert len(data) <= 1024, "single-chunk BLAKE3 only"
    iv = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
          0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    perm = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
    mask = 0xFFFFFFFF

    def rotr(x, n):
        return ((x >> n) | (x << (32 - n)) & mask) & mask

    def g(s, a, b, c, d, mx, my):
        s[a] = (s[a] + s[b] + mx) & mask; s[d] = rotr(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & mask;      s[b] = rotr(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b] + my) & mask; s[d] = rotr(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & mask;      s[b] = rotr(s[b] ^ s[c], 7)

    # One chunk (<=1024 bytes), processed block by block (64 bytes
    # each): chaining value carries across blocks; flags are
    # CHUNK_START(1) on the first, CHUNK_END(2)|ROOT(8) on the last.
    cv = iv[:]
    blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
    out = None
    for idx, block in enumerate(blocks):
        words = [int.from_bytes(block.ljust(64, b"\x00")[i:i + 4], "little")
                 for i in range(0, 64, 4)]
        flags = (1 if idx == 0 else 0) | (2 | 8 if idx == len(blocks) - 1 else 0)
        state = cv + [iv[0], iv[1], iv[2], iv[3], 0, 0, len(block), flags]
        m = words[:]
        for rnd in range(7):
            g(state, 0, 4, 8, 12, m[0], m[1]);  g(state, 1, 5, 9, 13, m[2], m[3])
            g(state, 2, 6, 10, 14, m[4], m[5]); g(state, 3, 7, 11, 15, m[6], m[7])
            g(state, 0, 5, 10, 15, m[8], m[9]); g(state, 1, 6, 11, 12, m[10], m[11])
            g(state, 2, 7, 8, 13, m[12], m[13]); g(state, 3, 4, 9, 14, m[14], m[15])
            if rnd < 6:
                m = [m[perm[i]] for i in range(16)]
        out = [(state[i] ^ state[i + 8]) & mask for i in range(8)]
        cv = out
    return b"".join(w.to_bytes(4, "little") for w in out)


_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = x * _ED_I % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = 4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)


def _ed_add(p, q):
    x1, y1 = p; x2, y2 = q
    denom = pow(1 + _ED_D * x1 * x2 * y1 * y2, _ED_Q - 2, _ED_Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _ED_Q
    denom = pow(1 - _ED_D * x1 * x2 * y1 * y2, _ED_Q - 2, _ED_Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _ED_Q
    return x3, y3


def _ed_mul(p, e: int):
    if e == 0:
        return 0, 1
    q = _ed_mul(p, e // 2)
    q = _ed_add(q, q)
    if e & 1:
        q = _ed_add(q, p)
    return q


def _ed_encode_point(p) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _ed25519_sign(seed: bytes, msg: bytes) -> tuple[bytes, bytes]:
    """Return (public_key, signature) for a 32-byte seed (RFC 8032)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pubkey = _ed_encode_point(_ed_mul(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _ED_L
    r_point = _ed_encode_point(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_point + pubkey + msg).digest(),
                       "little") % _ED_L
    s = (r + k * a) % _ED_L
    return pubkey, r_point + s.to_bytes(32, "little")


def _bech32_address_bytes(address: str) -> bytes:
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    hrp, _, data_part = address.rpartition("1")
    if hrp != "nusa":
        raise Failure(f"unexpected address hrp in {address!r}")
    values = [charset.index(c) for c in data_part][:-6]  # drop checksum
    acc, bits, out = 0, 0, bytearray()
    for v in values:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if len(out) != 20:
        raise Failure(f"address {address} decoded to {len(out)} bytes, want 20")
    return bytes(out)


def _bech32_encode_address(payload20: bytes) -> str:
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def polymod(values):
        chk, gen = 1, [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        for v in values:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]
        return chk

    hrp = "nusa"
    # convertbits 8 -> 5
    acc, bits, data = 0, 0, []
    for b in payload20:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    hrp_expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    const = polymod(hrp_expanded + data + [0] * 6) ^ 1
    checksum = [(const >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(charset[d] for d in data + checksum)


def _derive_address(seed: bytes) -> str:
    pubkey, _ = _ed25519_sign(seed, b"")
    return _bech32_encode_address(_blake3_single_chunk(pubkey)[:20])


def build_signed_tx(to: str, amount: int, fee: int, sequence: int) -> str:
    unsigned = (
        bytes([1])
        + CHAIN_ID.to_bytes(4, "big")
        + sequence.to_bytes(8, "big")
        + fee.to_bytes(16, "big")
        + amount.to_bytes(16, "big")
        + _bech32_address_bytes(to)
    )
    # Pubkey is part of the unsigned bytes; sign a placeholder-free
    # construction: derive pubkey first via a dummy sign, then sign
    # the real digest. (Ed25519 pubkey depends only on the seed.)
    pubkey, _ = _ed25519_sign(DEV_SEED, b"")
    unsigned += pubkey + (0).to_bytes(2, "big")  # empty memo
    _, signature = _ed25519_sign(DEV_SEED, _blake3_single_chunk(unsigned))
    return "0x" + (unsigned + signature).hex()


def _signer_self_check() -> None:
    # Published vector: web3-client/test.mjs buildSignedTx with the
    # dev seed, to=self, amount=10000, fee=1, sequence=0.
    expected = (
        "0x014e488a8400000000000000000000000000000000000000000000000100000000000000000000000000002710"
        "83561adb398fd87f8e7ed8331bff2fcb945733cc8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
        "0000"
        "1fb0ff1d81acb9f302f078fb165da214add5738540683b4851b48c5c170437fda4fecd6b883e4af5aaa8ba8153daeda6a2c6a9fef6cf49fcb35fde70eb41ab0b"
    )
    got = build_signed_tx(DEV_SENDER, 10_000, 1, 0)
    if got != expected:
        raise Failure("internal tx signer does not reproduce the "
                      "web3-client test vector; refusing to submit txs")
    if _derive_address(DEV_SEED) != DEV_SENDER:
        raise Failure("address derivation does not reproduce the "
                      "published dev sender address")
    log("tx signer self-check OK (matches web3-client/test.mjs vector)")


# Recipient for the boot-test transfers (derived, valid bech32).
DEV_ADDRESS = _derive_address(RECIPIENT_SEED)


# ---------------------------------------------------------------- postgres

class Postgres:
    """A scratch Postgres the test may write blocks/faucet credits to."""

    def __init__(self, url: str, description: str, cleanup=None):
        self.url = url
        self.description = description
        self._cleanup = cleanup

    def cleanup(self) -> None:
        if self._cleanup:
            try:
                self._cleanup()
            except Exception as e:  # cleanup must not mask the result
                log(f"warning: postgres cleanup failed: {e}")


def postgres_from_url(url: str, allow_remote: bool) -> Postgres:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    query = urllib.parse.parse_qs(parsed.query)
    socket_dir = query.get("host", [""])[0]
    is_local = host in ("127.0.0.1", "localhost", "::1", "") or socket_dir.startswith("/")
    if not is_local and not allow_remote:
        raise Blocked(
            f"DATABASE_URL host {host!r} is not local; this test writes "
            "blocks and faucet credits. Use a scratch database, or pass "
            "--allow-remote-db if you really mean it."
        )
    return Postgres(url, f"external DATABASE_URL ({host or socket_dir})")


def postgres_from_pgserver(workdir: Path) -> Postgres | None:
    try:
        import pgserver  # type: ignore
    except ImportError:
        return None
    pgdata = workdir / "pgdata"
    # pgserver initdb's a cluster (dropping privileges to its own
    # user when we run as root) but only serves a Unix socket with an
    # empty-host URI (postgresql://postgres:@/postgres?host=<dir>),
    # which sqlx rejects: "Configuration(EmptyHost)". So: let
    # pgserver create the cluster, stop it, then restart the same
    # data dir ourselves with a TCP listener on 127.0.0.1.
    server = pgserver.get_server(str(pgdata))
    server.cleanup()  # stop the socket-only instance
    pg_ctl = Path(pgserver.__file__).parent / "pginstall/bin/pg_ctl"
    if not pg_ctl.is_file():
        raise Blocked(f"pgserver installed but pg_ctl not found at {pg_ctl}")
    owner = pgdata.stat().st_uid
    run_as = {"user": owner} if os.geteuid() == 0 and owner != 0 else {}
    env = dict(os.environ, HOME=str(pgdata))
    port = free_port()
    subprocess.run(
        [str(pg_ctl), "-D", str(pgdata),
         "-l", str(pgdata / "boot-test-postgres.log"),
         "-o", f"-p {port} -h 127.0.0.1 -k {pgdata}", "-w", "start"],
        check=True, capture_output=True, text=True, env=env, **run_as)

    def stop() -> None:
        subprocess.run([str(pg_ctl), "-D", str(pgdata), "-m", "fast", "-w", "stop"],
                       capture_output=True, text=True, env=env, **run_as)

    return Postgres(f"postgres://postgres@127.0.0.1:{port}/postgres",
                    f"pgserver bundled Postgres (TCP 127.0.0.1:{port})",
                    cleanup=stop)


def _find_pg_bin(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for cand in sorted(glob.glob(f"/usr/lib/postgresql/*/bin/{name}"), reverse=True):
        return cand
    return None


def postgres_from_system(workdir: Path) -> Postgres | None:
    initdb, pg_ctl = _find_pg_bin("initdb"), _find_pg_bin("pg_ctl")
    if not initdb or not pg_ctl:
        return None
    if os.geteuid() == 0:
        # initdb/postgres refuse to run as root; pgserver handles this
        # by dropping to its own user, the system binaries do not.
        log("system Postgres binaries found but running as root; "
            "initdb would refuse. Skipping this source.")
        return None
    pgdata = workdir / "pgdata"
    port = free_port()
    subprocess.run([initdb, "-D", str(pgdata), "-U", "postgres",
                    "--auth=trust"], check=True, capture_output=True, text=True)
    subprocess.run([pg_ctl, "-D", str(pgdata), "-l", str(workdir / "postgres.log"),
                    "-o", f"-p {port} -h 127.0.0.1 -k {workdir}",
                    "start"], check=True, capture_output=True, text=True)

    def stop() -> None:
        subprocess.run([pg_ctl, "-D", str(pgdata), "-m", "fast", "stop"],
                       capture_output=True, text=True)

    return Postgres(f"postgres://postgres@127.0.0.1:{port}/postgres",
                    f"system Postgres ({pg_ctl}) on port {port}", cleanup=stop)


def obtain_postgres(args, workdir: Path) -> Postgres:
    url = args.database_url or os.environ.get("DATABASE_URL", "").strip()
    if url:
        return postgres_from_url(url, args.allow_remote_db)
    pg = postgres_from_pgserver(workdir)
    if pg:
        return pg
    pg = postgres_from_system(workdir)
    if pg:
        return pg
    raise Blocked(
        "no Postgres available: DATABASE_URL is unset, the `pgserver` "
        "pip package is not installed, and no usable system "
        "initdb/pg_ctl was found. Fix one of: "
        "`pip install pgserver`, install PostgreSQL, or set "
        "DATABASE_URL to a scratch database."
    )


# ---------------------------------------------------------------- node

def find_node_binary(args) -> Path:
    candidates = []
    if args.node_bin:
        candidates.append(Path(args.node_bin))
    if os.environ.get("NUSA_NODE_BIN"):
        candidates.append(Path(os.environ["NUSA_NODE_BIN"]))
    candidates += [REPO_ROOT / "target/debug/nusa-node",
                   REPO_ROOT / "target/release/nusa-node"]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    if args.build:
        log("building node binary: cargo build --locked --bin nusa-node")
        subprocess.run(["cargo", "build", "--locked", "--bin", "nusa-node"],
                       cwd=REPO_ROOT, check=True)
        return find_node_binary(argparse.Namespace(node_bin=None, build=False))
    raise Blocked(
        "nusa-node binary not found (looked in target/debug, "
        "target/release, $NUSA_NODE_BIN). Build it with "
        "`cargo build --locked --bin nusa-node` or pass --build."
    )


class Node:
    def __init__(self, binary: Path, database_url: str, workdir: Path, tag: str, *,
                 local_contract_opt_in: bool = False):
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.log_path = workdir / f"node-{tag}.log"
        env = dict(os.environ)
        # Strip anything that would change node behaviour or be picked
        # up from a developer shell; run with cwd=workdir so a repo
        # .env is never loaded by dotenvy.
        for key in ("VALIDATORS", "GENESIS_ALLOCATIONS",
                    "MINING_MODE", "MINER_ADDRESS", "NUSA_NETWORK",
                    "NUSA_PRODUCTION", "NUSA_UPGRADE_ADMIN_PUBKEY",
                    "NUSA_TEST_DATABASE_URL"):
            env.pop(key, None)
        env.update({
            "DATABASE_URL": database_url,
            "RPC_BIND": "127.0.0.1",
            "RPC_PORT": str(self.port),
            "FAUCET_ENABLED": "true",
            "FAUCET_COOLDOWN_SECS": "0",
            # Enables POST /v1/control/produce_block; with a key set,
            # every POST (JSON-RPC included) needs the x-api-key header.
            "RPC_API_KEY": API_KEY,
            "RPC_API_KEYS": SERVICE_API_KEY,
            "RPC_PUBLIC_API_KEY": PUBLIC_API_KEY,
            "RPC_WATCHDOG_API_KEY": WATCHDOG_API_KEY,
            "RPC_CORS_ORIGINS": WALLET_ORIGIN,
            "NUSA_NETWORK": "dev",
            "NUSA_CHAIN_ID": str(CHAIN_ID),
            "NUSA_GENESIS_HASH": "",
            "NUSA_REQUIRE_PQ": "false",
            "NUSA_ENABLE_EXPERIMENTAL_ZK": "false",
            "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES": "1" if local_contract_opt_in else "false",
            "TRUSTED_RPC": "false",
            "NUSA_ALLOW_UNVERIFIED_SNAPSHOT_IMPORT": "false",
            "NUSA_SNAPSHOT_MAC_KEY": "11" * 32,
        })
        self._log_file = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(binary)], cwd=workdir, env=env,
            stdout=self._log_file, stderr=subprocess.STDOUT)
        log(f"node ({tag}) pid={self.proc.pid} rpc={self.base} log={self.log_path}")

    def _tail(self, lines: int = 30) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace")
                             .splitlines()[-lines:])
        except OSError:
            return "(no node log)"

    def wait_health(self, timeout: float = 90.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise Failure(
                    f"node exited early (code {self.proc.returncode}); "
                    f"log tail:\n{self._tail()}")
            try:
                with urllib.request.urlopen(self.base + "/health", timeout=2) as r:
                    if r.status == 200:
                        log(f"health OK: {r.read().decode(errors='replace').strip()}")
                        return
            except (urllib.error.URLError, OSError):
                time.sleep(0.5)
        raise Failure(f"node did not answer /health in {timeout:.0f}s; "
                      f"log tail:\n{self._tail()}")

    def rpc(self, method: str, params=None, key=API_KEY):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": params if params is not None else []}).encode()
        req = urllib.request.Request(
            self.base + "/", data=body,
            headers={"Content-Type": "application/json", "x-api-key": key})
        with urllib.request.urlopen(req, timeout=10) as r:
            payload = json.loads(r.read())
        if payload.get("error"):
            raise Failure(f"RPC {method} error: {payload['error']}")
        return payload.get("result")

    def latest_block(self):
        return self.rpc("nusa_getLatestBlock")

    def produce_block(self) -> dict:
        req = urllib.request.Request(
            self.base + "/v1/control/produce_block", data=b"{}",
            headers={"Content-Type": "application/json", "x-api-key": API_KEY},
            method="POST")
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())

    def transfer_and_produce(self, start_height: int) -> dict:
        """Faucet-funded signed transfer + produce_block via the API.

        Returns the new tip. The producer makes no empty blocks, so
        the signed tx in the mempool is what gives it work.
        """
        sequence = int(self.rpc("nusa_getSequence", [DEV_SENDER]))
        raw = build_signed_tx(DEV_ADDRESS, TX_AMOUNT, TX_FEE, sequence)
        tx_hash = self.rpc("nusa_sendRawTx", [raw], key=PUBLIC_API_KEY)
        log(f"transfer accepted: seq={sequence} hash={tx_hash}")
        produced = self.produce_block()
        log(f"produce_block API: {produced}")
        tip = self.wait_height_at_least(start_height + 1, timeout=30)
        log(f"height advanced {start_height} -> {tip['height']} "
            f"(tx_count={tip['tx_count']})")
        return tip

    def wait_height_at_least(self, target: int, timeout: float = 60.0) -> dict:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise Failure(f"node exited while waiting for height "
                              f"{target}; log tail:\n{self._tail()}")
            last = self.latest_block()
            if last and int(last["height"]) >= target:
                return last
            time.sleep(0.5)
        raise Failure(f"height did not reach {target} in {timeout:.0f}s "
                      f"(last={last}); log tail:\n{self._tail()}")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                log("node ignored SIGTERM for 15s; sending SIGKILL")
                self.proc.kill()
                self.proc.wait(timeout=10)
        self._log_file.close()
        log(f"node stopped (exit {self.proc.returncode})")


# -------------------------------------- real direct RPC / proxy authorization

def rpc_body(method, params=None):
    return {"jsonrpc": "2.0", "id": 1, "method": method,
            "params": [] if params is None else params}


def http_request(port, method, path, body=None, key=None, extra=None):
    """Loopback only, no redirects or environment proxy, bounded response."""
    headers = dict(extra or {})
    if key is not None:
        headers["x-api-key"] = key
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        try:
            data = response.read(MAX_TEST_RESPONSE + 1)
            if len(data) > MAX_TEST_RESPONSE:
                raise Failure("oversized RPC test response")
            return response.status, response.headers, data
        finally:
            response.close()
    finally:
        conn.close()


def expect_status(port, method, path, status, body=None, key=None, extra=None):
    actual, headers, data = http_request(port, method, path, body, key, extra)
    if actual != status:
        raise Failure(f"{method} {path}: expected HTTP {status}, got {actual}")
    return headers, data


def expect_rpc(port, method, params=None, key=None, error=None, extra=None):
    _, data = expect_status(port, "POST", "/", 200, rpc_body(method, params), key, extra)
    result = json.loads(data)
    if result.get("id") != 1 or (error is None and result.get("error") is not None):
        raise Failure(f"unexpected JSON-RPC response for {method}")
    if error is not None:
        if result.get("result") is not None or (result.get("error") or {}).get("code") != error:
            raise Failure(f"expected JSON-RPC denial {error} for {method}")
    return result.get("result")


def check_cors_and_ws(port, *, proxied):
    preflight = {"Origin": WALLET_ORIGIN, "Access-Control-Request-Method": "POST",
                 "Access-Control-Request-Headers": "content-type,x-nusa-signature"}
    headers, _ = expect_status(port, "OPTIONS", "/", 204, extra=preflight)
    if headers.get_all("access-control-allow-origin") != [WALLET_ORIGIN]:
        raise Failure("allowed CORS origin missing or duplicated")
    preflight["Origin"] = "https://untrusted.scratch.invalid"
    headers, _ = expect_status(port, "OPTIONS", "/", 204, extra=preflight)
    if headers.get("access-control-allow-origin") is not None:
        raise Failure("unapproved CORS origin accepted")

    for origin, allowed in ((WALLET_ORIGIN, True), ("https://untrusted.scratch.invalid", False)):
        headers, _ = expect_status(port, "POST", "/", 200, rpc_body("eth_chainId"),
                                   None if proxied else PUBLIC_API_KEY, {"Origin": origin})
        expected = [origin] if allowed else None
        if headers.get_all("access-control-allow-origin") != expected:
            raise Failure("POST CORS origin policy violated")

    ws_headers = {"Connection": "Upgrade", "Upgrade": "websocket",
                  "Sec-WebSocket-Version": "13",
                  "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                  "Origin": WALLET_ORIGIN}
    if not proxied:
        expect_status(port, "GET", "/events/ws", 401, extra=ws_headers)
        expect_status(port, "GET", "/events/ws", 401, key="wrong-key", extra=ws_headers)
    headers, _ = expect_status(port, "GET", "/events/ws", 101,
                               key=None if proxied else PUBLIC_API_KEY, extra=ws_headers)
    if headers.get("sec-websocket-accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=":
        raise Failure("invalid WebSocket handshake")
    ws_headers["Origin"] = "https://untrusted.scratch.invalid"
    expect_status(port, "GET", "/events/ws", 403,
                  key=None if proxied else PUBLIC_API_KEY, extra=ws_headers)


def start_caddy(binary, node, workdir):
    """Run the committed proxy rules, changing only listener/upstream for CI."""
    port = free_port()
    source = (REPO_ROOT / "deploy/vps/Caddyfile").read_text()
    site = "rpc.zahran.live {"
    upstream = "reverse_proxy 127.0.0.1:8545 {"
    if source.count(site) != 1 or source.count(upstream) != 2:
        raise Failure("Caddyfile listener/upstream shape changed; review the live test")
    config = ("{\n\tadmin off\n}\n" + source
              .replace(site, f"http://127.0.0.1:{port} {{\n\tbind 127.0.0.1")
              .replace(upstream, f"reverse_proxy 127.0.0.1:{node.port} {{"))
    path = workdir / "Caddyfile"
    path.write_text(config)
    env = dict(os.environ, RPC_PUBLIC_API_KEY=PUBLIC_API_KEY,
               HOME=str(workdir), XDG_DATA_HOME=str(workdir / "caddy-data"),
               XDG_CONFIG_HOME=str(workdir / "caddy-config"))
    subprocess.run([str(binary), "validate", "--config", str(path), "--adapter", "caddyfile"],
                   env=env, cwd=workdir, check=True, timeout=30)
    logfile = (workdir / "caddy.log").open("wb")
    try:
        proc = subprocess.Popen([str(binary), "run", "--config", str(path), "--adapter", "caddyfile"],
                                env=env, cwd=workdir, stdout=logfile, stderr=subprocess.STDOUT)
    finally:
        logfile.close()
    return proc, port


def stop_caddy(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def verify_rpc_policy(node, workdir, caddy_bin):
    original_tip = node.latest_block()
    original_balance = node.rpc("nusa_getBalance", [DEV_SENDER])
    faucet = [DEV_SENDER, "1"]
    for key in (None, "wrong-key"):
        expect_status(node.port, "POST", "/", 401, rpc_body("eth_chainId"), key)
    for key in (API_KEY, SERVICE_API_KEY, PUBLIC_API_KEY):
        if expect_rpc(node.port, "eth_chainId", key=key) != hex(CHAIN_ID):
            raise Failure("authorized read returned unexpected chain ID")
    expect_rpc(node.port, "nusa_faucet", faucet, PUBLIC_API_KEY, error=-32601)
    expect_rpc(node.port, "nusa_sendTx", [], PUBLIC_API_KEY, error=-32601)
    expect_rpc(node.port, "eth_futureMethod", [], PUBLIC_API_KEY, error=-32601)
    # Dedicated scoped chain identity read; never widen watchdog JSON-RPC/root.
    original_genesis = node.rpc("nusa_getBlock", [0], API_KEY)
    for key in (API_KEY, WATCHDOG_API_KEY):
        headers, raw_identity = expect_status(node.port, "GET", "/v1/chain/identity", 200, key=key)
        identity = json.loads(raw_identity)
        if identity != {"chain_id": CHAIN_ID, "height": 0, "genesis_hash": original_genesis["hash"]} or headers.get("cache-control") != "no-store":
            raise Failure("scoped identity read disagrees with stored height-zero")
    for key in (None, PUBLIC_API_KEY, "wrong-key"):
        expect_status(node.port, "GET", "/v1/chain/identity", 401, key=key)
    expect_status(node.port, "POST", "/", 403, rpc_body("eth_chainId"), WATCHDOG_API_KEY)
    expect_status(node.port, "GET", "/state/snapshot/export", 403, key=WATCHDOG_API_KEY)
    log("watchdog identity read pinned to stored genesis and root/snapshot access still denied")
    # The real internal export provides a structurally valid import body.
    # Never enable uncertified import, and never submit a real external snapshot.
    _, snapshot_data = expect_status(node.port, "GET", "/state/snapshot/export", 200, key=API_KEY)
    snapshot = json.loads(snapshot_data)
    for key in (None, "wrong-key", PUBLIC_API_KEY):
        expect_status(node.port, "GET", "/state/snapshot/export", 401, key=key)
        expect_status(node.port, "POST", "/state/snapshot/import", 401, snapshot, key)
        expect_status(node.port, "POST", "/v1/control/produce_block", 401, {}, key)
    expect_status(node.port, "POST", "/state/snapshot/import", 403, snapshot, API_KEY)
    expect_status(node.port, "POST", "/token/transfer", 401, {}, PUBLIC_API_KEY,
                  {"x-nusa-internal": "not-the-process-secret"})
    mixed = [rpc_body("eth_chainId"), rpc_body("nusa_faucet", faucet)]
    # The root currently accepts single requests, not batch arrays.
    status, _, _ = http_request(node.port, "POST", "/", mixed, PUBLIC_API_KEY)
    if status not in (400, 422):
        raise Failure(f"mixed bulk JSON-RPC must fail parsing, got {status}")
    check_cors_and_ws(node.port, proxied=False)
    log("direct RPC authorization, CORS and WebSocket checks passed")

    if caddy_bin is not None:
        proc, port = start_caddy(caddy_bin, node, workdir)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise Failure("Caddy exited before proxy health check")
                try:
                    status, _, _ = http_request(port, "GET", "/health")
                    if status == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.2)
            else:
                raise Failure("Caddy loopback proxy did not become healthy")
            if expect_rpc(port, "eth_chainId") != hex(CHAIN_ID):
                raise Failure("Caddy failed to inject public RPC key")
            spoof = {"x-nusa-internal": "not-the-process-secret"}
            # Even a supplied operator key must be replaced by public scope.
            expect_rpc(port, "nusa_faucet", faucet, API_KEY, error=-32601, extra=spoof)
            expect_rpc(port, "nusa_sendTx", [], API_KEY, error=-32601, extra=spoof)
            for key in (None, PUBLIC_API_KEY, API_KEY):
                for method, path, body in (
                    ("GET", "/state/snapshot/export", None),
                    ("POST", "/state/snapshot/import", snapshot),
                    ("POST", "/v1/control/produce_block", {}),
                    ("POST", "/dex/pool/bootstrap", {}),
                    ("POST", "/bridge/mint", {}),
                    ("GET", "/p2p/status", None),
                    ("GET", "/v1/chain/identity", None),
                    ("GET", "/metrics", None),
                    ("POST", "/unknown", {}),
                ):
                    expect_status(port, method, path, 403, body, key, spoof)
            expect_status(port, "POST", "/token/transfer", 401, {}, API_KEY, spoof)
            status, _, _ = http_request(port, "POST", "/", mixed, API_KEY)
            if status not in (400, 422):
                raise Failure(f"proxied mixed bulk JSON-RPC must fail parsing, got {status}")
            check_cors_and_ws(port, proxied=True)
            log("live Caddy public proxy authorization, CORS and WebSocket checks passed")
        finally:
            stop_caddy(proc)
    else:
        log("Caddy proxy test not requested; direct RPC only")

    if node.latest_block() != original_tip or node.rpc("nusa_getBalance", [DEV_SENDER]) != original_balance:
        raise Failure("denied RPC attempts changed committed scratch state")
    log("denied RPC attempts left committed tip and sender balance unchanged")


# ---------------------------------------------------------------- test

def verify_network_boot_refusal(binary, workdir):
    # Explicit isolated fixture settings: never use a working database or
    # derive invalid-config cases from the caller's current security policy.
    base = dict(os.environ, NUSA_NETWORK="dev", NUSA_CHAIN_ID="1313376900",
                NUSA_PRODUCTION="false", NUSA_REQUIRE_PQ="false",
                NUSA_ENABLE_EXPERIMENTAL_ZK="false", NUSA_GENESIS_HASH="0x" + "77" * 32,
                NUSA_ALLOW_LOCAL_CONTRACT_ROUTES="false", VALIDATORS="",
                DATABASE_URL="postgres://invalid:invalid@127.0.0.1:1/never-open")
    for key in ("BRIDGE_REQUIRE_LIGHT_CLIENT", "BRIDGE_EXTERNAL_CHAIN_ID", "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT", "BRIDGE_EXTERNAL_CHECKPOINT_HASH", "BRIDGE_EXTERNAL_VALIDATORS", "BRIDGE_EXTERNAL_THRESHOLD", "BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS", "BRIDGE_EXTERNAL_EVM"):
        base.pop(key, None)
    cases = [
        ({"NUSA_NETWORK": "testnet"}, "NUSA_CHAIN_ID"),
        ({"NUSA_NETWORK": "mainnet", "NUSA_CHAIN_ID": "1313376901"}, "NUSA_CHAIN_ID"),
        ({"NUSA_NETWORK": ""}, "NUSA_NETWORK"),
        ({"NUSA_NETWORK": "mainnett"}, "NUSA_NETWORK"),
        ({"NUSA_PRODUCTION": "treu"}, "NUSA_PRODUCTION"),
        ({"NUSA_REQUIRE_PQ": "1"}, "NUSA_REQUIRE_PQ"),
        ({"NUSA_REQUIRE_PQ": ""}, "NUSA_REQUIRE_PQ"),
        ({"NUSA_ENABLE_EXPERIMENTAL_ZK": "ture"}, "NUSA_ENABLE_EXPERIMENTAL_ZK"),
        ({"NUSA_GENESIS_HASH": "0x0"}, "NUSA_GENESIS_HASH"),
        ({"NUSA_GENESIS_HASH": "0x" + "AA" * 32}, "NUSA_GENESIS_HASH"),
        ({"NUSA_NETWORK": "testnet", "NUSA_CHAIN_ID": "1313376901",
          "NUSA_GENESIS_HASH": ""}, "NUSA_GENESIS_HASH"),
        ({"NUSA_NETWORK": "mainnet", "NUSA_ENABLE_EXPERIMENTAL_ZK": "true"},
         "NUSA_ENABLE_EXPERIMENTAL_ZK"),
        ({"NUSA_NETWORK": "testnet", "NUSA_CHAIN_ID": "1313376901",
          "NUSA_ENABLE_EXPERIMENTAL_ZK": "yes"}, "NUSA_ENABLE_EXPERIMENTAL_ZK"),
        ({"NUSA_PRODUCTION": "1", "NUSA_ENABLE_EXPERIMENTAL_ZK": "1"},
         "NUSA_ENABLE_EXPERIMENTAL_ZK"),
        ({"NUSA_NETWORK": "mainnet", "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES": "1"},
         "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES"),
        ({"NUSA_NETWORK": "testnet", "NUSA_CHAIN_ID": "1313376901",
          "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES": "true"}, "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES"),
        ({"NUSA_PRODUCTION": "1", "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES": "yes"},
         "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES"),
        ({"NUSA_NETWORK": "dev", "VALIDATORS": "fixture-validator",
          "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES": "TRUE"}, "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES"),
        ({"BRIDGE_REQUIRE_LIGHT_CLIENT": "true"}, "BRIDGE_REQUIRE_LIGHT_CLIENT"),
        ({"BRIDGE_EXTERNAL_EVM": "1"}, "BRIDGE_EXTERNAL_EVM"),
        ({"BRIDGE_EXTERNAL_THRESHOLD": "129"}, "BRIDGE_EXTERNAL_THRESHOLD"),
        ({"BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS": "typo"}, "BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS"),
        ({"BRIDGE_EXTERNAL_CHAIN_ID": "scratch", "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT": "0",
          "BRIDGE_EXTERNAL_CHECKPOINT_HASH": "0x0", "BRIDGE_EXTERNAL_VALIDATORS": "fixture"},
         "BRIDGE_EXTERNAL_CHECKPOINT_HASH"),
    ]
    for changes, field in cases:
        result = subprocess.run([str(binary)], cwd=workdir, env=dict(base, **changes),
                                capture_output=True, text=True, timeout=15)
        if (result.returncode != 1 or "Network config refused:" not in result.stderr
                or field not in result.stderr
                or "Storage backend:" in result.stdout or "Block producer service starting" in result.stdout):
            raise Failure(f"node did not fail closed before state access for {field}")
    # Unix subprocesses can carry non-UTF-8 values; those must not silently
    # become indistinguishable from unset settings.
    if os.supports_bytes_environ:
        for field in ("NUSA_NETWORK", "NUSA_CHAIN_ID", "NUSA_REQUIRE_PQ", "NUSA_GENESIS_HASH", "NUSA_ALLOW_LOCAL_CONTRACT_ROUTES", "VALIDATORS", "BRIDGE_REQUIRE_LIGHT_CLIENT", "BRIDGE_EXTERNAL_THRESHOLD"):
            raw_env = {os.fsencode(k): os.fsencode(v) for k, v in base.items()}
            raw_env[os.fsencode(field)] = b"\xff"
            result = subprocess.run([str(binary)], cwd=workdir, env=raw_env,
                                    capture_output=True, text=True, timeout=15)
            if (result.returncode != 1 or "Network config refused:" not in result.stderr
                    or field not in result.stderr or "not valid Unicode" not in result.stderr):
                raise Failure(f"non-Unicode {field} did not fail closed")
    log("crossed networks and malformed/unsupported security policies refused before database access")

def run_boot_test(binary: Path, pg: Postgres, workdir: Path, caddy_bin=None) -> None:
    _signer_self_check()
    verify_network_boot_refusal(binary, workdir)
    log(f"postgres: {pg.description}")
    node = Node(binary, pg.url, workdir, "first")
    try:
        node.wait_health()
        first = node.latest_block()
        original_genesis = node.rpc("nusa_getBlock", [0])
        if not original_genesis or not original_genesis.get("hash"):
            raise Failure("height-zero genesis record unavailable")
        start_height = int(first["height"]) if first else 0
        log(f"initial latest block: {first}")

        sender_before = int(node.rpc("nusa_getBalance", [DEV_SENDER]))
        node.rpc("nusa_faucet", [DEV_SENDER, str(FAUCET_AMOUNT)])
        sender_funded = int(node.rpc("nusa_getBalance", [DEV_SENDER]))
        if sender_funded != sender_before + FAUCET_AMOUNT:
            raise Failure(f"faucet credit wrong: before={sender_before} "
                          f"after={sender_funded} expected "
                          f"{sender_before + FAUCET_AMOUNT}")
        log(f"faucet credit OK: sender {sender_before} -> {sender_funded} units")

        recipient_before = int(node.rpc("nusa_getBalance", [DEV_ADDRESS]))
        tip = node.transfer_and_produce(start_height)
        recipient_after = int(node.rpc("nusa_getBalance", [DEV_ADDRESS]))
        if recipient_after != recipient_before + TX_AMOUNT:
            raise Failure(f"transfer credit wrong: recipient "
                          f"{recipient_before} -> {recipient_after}, "
                          f"expected +{TX_AMOUNT}")
        log(f"transfer credit OK: recipient {recipient_before} -> "
            f"{recipient_after} units")

        height, block_hash = int(tip["height"]), tip["hash"]
        log(f"pre-restart tip: height={height} hash={block_hash}")
        verify_rpc_policy(node, workdir, caddy_bin)
    finally:
        node.stop()

    # Attempt only the already-created scratch DB using a different
    # canonical identity; do not rewrite or corrupt its actual genesis row.
    wrong = "0x" + ("55" if original_genesis["hash"] != "0x" + "55" * 32 else "66") * 32
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "LANG", "TZ", "TMPDIR", "LD_LIBRARY_PATH"}}
    env.update(NUSA_NETWORK="dev", NUSA_CHAIN_ID=str(CHAIN_ID),
               NUSA_GENESIS_HASH=wrong, NUSA_PRODUCTION="false",
               NUSA_REQUIRE_PQ="false", NUSA_ENABLE_EXPERIMENTAL_ZK="false",
               NUSA_STORAGE="postgres", DATABASE_URL=pg.url, RPC_BIND="127.0.0.1",
               RPC_PORT=str(free_port()), FAUCET_ENABLED="false")
    refused = subprocess.run([str(binary)], cwd=workdir, env=env,
                             capture_output=True, text=True, timeout=20)
    if (refused.returncode == 0 or "stored genesis record does not match" not in refused.stderr
            or "Block producer service starting" in refused.stdout):
        raise Failure("node accepted a different genesis identifier on existing scratch state")
    log("stored genesis identifier mismatch refused before producer startup")

    node = Node(binary, pg.url, workdir, "restart")
    try:
        node.wait_health()
        tip = node.latest_block()
        if not tip or int(tip["height"]) < height:
            raise Failure(f"height went backwards across restart: "
                          f"was {height}, now {tip}")
        log(f"post-restart tip: height={tip['height']} hash={tip['hash']}")

        if node.rpc("nusa_getBlock", [0]) != original_genesis:
            raise Failure("original genesis record changed after refused restart")
        log("original height-zero genesis record preserved")
        same = node.rpc("nusa_getBlock", [height])
        if not same or same["hash"] != block_hash:
            raise Failure(f"block {height} changed across restart: "
                          f"was {block_hash}, now {same}")
        log(f"block {height} hash persisted: {block_hash}")

        balance = int(node.rpc("nusa_getBalance", [DEV_ADDRESS]))
        if balance != recipient_after:
            raise Failure(f"recipient balance did not persist: was "
                          f"{recipient_after}, now {balance}")
        log(f"recipient balance persisted: {balance} units")

        # Production resumes from the persisted tip: a second signed
        # transfer (next sequence) must land in a new block.
        resumed = node.transfer_and_produce(int(tip["height"]))
        balance2 = int(node.rpc("nusa_getBalance", [DEV_ADDRESS]))
        if balance2 != recipient_after + TX_AMOUNT:
            raise Failure(f"post-restart transfer credit wrong: "
                          f"{recipient_after} -> {balance2}")
        log(f"block production resumed after restart: height "
            f"{resumed['height']}, recipient balance {balance2} units")
    finally:
        node.stop()


# Ignored Postgres integration tests, in run order. The latency
# benchmark (pg_apply_latency_benchmark) is deliberately excluded:
# it seeds thousands of rows and asserts nothing.
PG_INTEGRATION_TESTS = [
    "pg_ambient_tx_atomicity_and_sequence_reset",
    "pg_snapshot_restore_round_trip",
    "pg_governance_cancel_refunds_escrow_proposer_only",
    # Batch 11 helpers on PG (supply counters + snapshot MAC).
    # Last: imports a snapshot over the scratch DB.
    "pg_batch11_supply_and_snapshot_mac_restart",
]


def run_pg_test(pg: Postgres, name: str) -> None:
    log(f"running ignored Postgres integration test {name}")
    env = dict(os.environ, NUSA_TEST_DATABASE_URL=pg.url)
    proc = subprocess.run(
        ["cargo", "test", "--locked", name,
         "--", "--ignored", "--nocapture"],
        cwd=REPO_ROOT, env=env)
    if proc.returncode != 0:
        raise Failure(f"Postgres integration test {name} failed "
                      f"(exit {proc.returncode})")
    log(f"Postgres integration test {name} passed")


def run_governance_test(pg: Postgres) -> None:
    run_pg_test(pg, "pg_governance_cancel_refunds_escrow_proposer_only")


def run_pg_integration_tests(pg: Postgres) -> None:
    for name in PG_INTEGRATION_TESTS:
        run_pg_test(pg, name)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--database-url", help="scratch Postgres URL "
                    "(default: $DATABASE_URL, else pgserver/system Postgres)")
    ap.add_argument("--allow-remote-db", action="store_true",
                    help="allow a non-local DATABASE_URL (writes blocks!)")
    ap.add_argument("--node-bin", help="path to nusa-node binary")
    ap.add_argument("--caddy-bin", type=Path, help="test the actual Caddyfile via this installed binary")
    ap.add_argument("--build", action="store_true",
                    help="cargo build the node binary if missing")
    ap.add_argument("--governance-test", action="store_true",
                    help="also run the ignored pg_governance_cancel test")
    ap.add_argument("--pg-integration-tests", action="store_true",
                    help="also run all ignored Postgres integration "
                         "tests (except the latency benchmark), "
                         "sequentially; includes --governance-test")
    ap.add_argument("--keep", action="store_true",
                    help="keep the temp workdir (logs + pgdata) for debugging")
    ap.add_argument("--check-only", action="store_true",
                    help="only report Postgres/binary availability, exit 0/2")
    args = ap.parse_args()

    workdir = Path(tempfile.mkdtemp(prefix="nusa-boot-test-"))
    pg = None
    try:
        pg = obtain_postgres(args, workdir)
        binary = find_node_binary(args)
        log(f"node binary: {binary}")
        if args.check_only:
            log(f"CHECK OK: postgres={pg.description}")
            return 0
        caddy_bin = args.caddy_bin.resolve() if args.caddy_bin else None
        if caddy_bin is not None and not (caddy_bin.is_file() and os.access(caddy_bin, os.X_OK)):
            raise Blocked("requested Caddy binary is not executable")
        run_boot_test(binary, pg, workdir, caddy_bin)
        if args.pg_integration_tests:
            run_pg_integration_tests(pg)
        elif args.governance_test:
            run_governance_test(pg)
        log("PASS: boot + block production + restart persistence verified")
        return 0
    except Blocked as e:
        log(f"BLOCKED: {e}")
        return 2
    except Failure as e:
        log(f"FAIL: {e}")
        return 1
    finally:
        if pg:
            pg.cleanup()
        if args.keep:
            log(f"workdir kept: {workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
