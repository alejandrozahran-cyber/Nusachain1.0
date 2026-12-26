#!/usr/bin/env python3
"""Phase 7 finalized-TPS benchmark (honest measurement, local sandbox).

Boots the node binary (release by default) against the portable
Postgres cluster from the acceptance harness, in two topologies:

  single  one dev node (BlockProducer interval path, no BFT)
  3val    three BFT validators, separate DBs, P2P gossip
  4val    four BFT validators, same CI host, separate DBs, P2P gossip

and drives two kinds of load, each pre-signed BEFORE the timed window
(client signing cost is excluded and stated as such; submission,
admission, gossip, consensus, execution, persistence and finalization
are all inside the timed window):

  module  signed POST /token/transfer (alice -> bob, 1 DEMO unit).
          The HTTP response returns only after the op's block
          finalizes on the receiving node (or 202 after
          MODULE_OP_WAIT_SECS), so per-op latency is exact.
  native  signed raw tx via JSON-RPC nusa_sendRawTx (sender -> bob,
          1 unit + 1 fee). Admission rejects sequence != on-chain
          sequence, so parallel load uses a pool of funded senders,
          one in-flight tx per sender. Finalization is observed by
          polling bob's balance; per-tx latency is therefore
          approximate (cumulative-finalized crossing times).

A scenario only counts ops that are FINALIZED: after submission the
script waits until every node reports the same height, block hash and
module state hash and identical alice/bob balances (native + DEMO),
and checks submitted == finalized_success + finalized_failed +
admission_rejected + unresolved, with bob's balance delta exactly
equal to finalized_success (no double-execute, no lost op).

Usage:
  python3 scripts/benchmark_tps.py [--profile release|debug]
      [--skip-build] [--quick] [--topologies single,3val]
      [--kinds module,native] [--concurrencies 1,10,50,100,200]
      [--label baseline] [--out results.json] [--tamper-check]

--tamper-check instead boots 3 validators with val1 proposing a wrong
post-state hash (NUSA_TAMPER_POST_STATE_HASH=1) and submits a batch of
module ops concurrently: they must still finalize exactly once via
honest proposers, with mismatch rejections in the honest logs.
"""
import argparse, concurrent.futures, hashlib, json, os, re, subprocess, sys, tempfile, time
import urllib.request, urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acceptance_phase4 as h

ROOT = h.ROOT
ZRAX = 1_000_000_000_000
SENDER_POOL = int(os.environ.get("TPS_SENDER_POOL", "200"))
CI_PG = "postgres://zarax_ci:zarax-ci-scratch@127.0.0.1:5432"

# Keep in lockstep with consensus/local_timings.rs. Only fixed numeric
# observations are copied out of local synthetic node logs, never raw lines.
LOCAL_TIMING_PREFIX = "ZARAX_LOCAL_CONSENSUS_TIMINGS_V1"
LOCAL_TIMING_STAGES = (
    "incoming_total", "incoming_prev_guard_wait", "incoming_signatures",
    "incoming_spec_guard_wait", "incoming_spec_exec", "fresh_proposal_total",
    "proposal_guard_wait", "proposal_spec_exec", "apply_total", "apply_lock_wait",
    "apply_signatures", "apply_exec_guard_wait", "apply_txn", "local_finalize_apply",
)
LOCAL_TIMING_TAIL_BYTES = 1024 * 1024


def latest_local_timing_snapshot(path):
    """Bounded last valid cumulative report, or None (not zero timings)."""
    try:
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            offset = max(0, size - LOCAL_TIMING_TAIL_BYTES)
            f.seek(offset)
            data = f.read(LOCAL_TIMING_TAIL_BYTES)
    except OSError:
        return None
    # Discard an incomplete initial line (tail read) and trailing line
    # (the process may have been stopped during a write).
    lines = data.split(b"\n")
    if offset:
        lines = lines[1:]
    lines = lines[:-1]
    expected = ("missed", *LOCAL_TIMING_STAGES)
    for raw in reversed(lines):
        if len(raw) > 4096 or not raw.startswith((LOCAL_TIMING_PREFIX + " ").encode()):
            continue
        try:
            words = raw.decode("ascii").split()
            if len(words) != len(expected) + 1 or words[0] != LOCAL_TIMING_PREFIX:
                continue
            parsed = {}
            for field, word in zip(expected, words[1:]):
                tag, value = word.split("=", 1)
                if tag != field:
                    raise ValueError("unexpected timing stage")
                parts = value.split(",")
                if len(parts) != (1 if field == "missed" else 3):
                    raise ValueError("unexpected counter count")
                if any(not re.fullmatch(r"[0-9]{1,20}", number) for number in parts):
                    raise ValueError("invalid timing counter")
                nums = [int(number) for number in parts]
                if any(n > (1 << 64) - 1 for n in nums):
                    raise ValueError("counter overflow")
                if field == "missed":
                    parsed[field] = nums[0]
                else:
                    count, total, maximum = nums
                    if maximum > total or (not count and (total or maximum)):
                        raise ValueError("inconsistent timing counters")
                    parsed[field] = dict(attempts=count, sum_us=total, max_us=maximum)
            return parsed
        except (ValueError, UnicodeDecodeError):
            continue
    return None


def configure_ci_postgres():
    """Use only the dedicated ephemeral GitHub Actions service; never DROP."""
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("ZARAX_AUDIT_SCRATCH") != "1":
        raise RuntimeError("--ci-postgres requires the dedicated scratch CI service")
    configure_scratch_postgres(CI_PG)


def configure_scratch_postgres(pg, psql="psql"):
    """Internal helper: caller owns a dedicated scratch cluster, never DROP."""
    h.PG = pg
    def execute(sql):
        subprocess.run([psql, pg + "/postgres", "-v", "ON_ERROR_STOP=1",
                        "-c", sql], check=True, timeout=30)
    def fresh(names):
        for name in names:
            if not re.fullmatch(r"nusa_bench_[a-z0-9_]+", name):
                raise RuntimeError("refusing a non-benchmark database name")
            # Collision fails closed. The ephemeral CI service is destroyed
            # by Actions, not by our script.
            execute(f'CREATE DATABASE "{name}"')
    h.ensure_postgres = lambda: execute("SELECT 1")
    h.fresh_dbs = fresh
    h.stop_postgres = lambda: None


def receipt_matches(row, tx_hash, sender, recipient, last_height):
    """Cross-check a committed native transfer independently of balance delta."""
    return (isinstance(row, dict) and row.get("hash") == tx_hash
            and row.get("from") == sender and row.get("to") == recipient
            and str(row.get("amount")) == "1" and str(row.get("fee")) == "1"
            and row.get("status") == "success" and type(row.get("height")) is int
            and 0 < row["height"] <= last_height)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return s[idx]


def http_raw(port, method, path, body=None, headers=None, timeout=90):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                 method=method, headers=headers or {})
    if data:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"null"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"null"), {k.lower(): v for k, v in e.headers.items()}
        except Exception:
            return e.code, raw.decode(errors="replace"), {k.lower(): v for k, v in e.headers.items()}


def committed_rpc_result(port, method, params, timeout=25):
    """Retry only the explicit committed-read busy response, within the timed run.

    The node deliberately returns -32005 rather than exposing speculative
    state while a block holds the mutation guard. Do not count a null as
    zero, retry a write, or hide another RPC error.
    """
    if method not in {"nusa_getBalance", "nusa_getLatestBlock", "nusa_getTx"}:
        raise ValueError("only committed benchmark read methods may retry")
    deadline = time.monotonic() + timeout
    while True:
        body = h.rpc(port, method, params)
        if not isinstance(body, dict) or "result" not in body:
            raise RuntimeError(f"{method} malformed RPC response on {port}: {str(body)[:250]}")
        error = body.get("error")
        if error is None:
            return body["result"]
        if (isinstance(error, dict) and error.get("code") == -32005
                and body["result"] is None):
            print(f"committed read busy, retry {method} on {port}: {error.get('message')}",
                  flush=True)
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{method} committed read remained busy on {port}: {error}")
            time.sleep(0.1)
            continue
        raise RuntimeError(f"{method} RPC error on {port}: {str(error)[:250]}")


def committed_balance(port, addr):
    value = committed_rpc_result(port, "nusa_getBalance", [addr])
    if not isinstance(value, str) or not value.isdecimal():
        raise RuntimeError(f"nusa_getBalance invalid committed result on {port}: {value!r}")
    return int(value)


def committed_latest(port):
    value = committed_rpc_result(port, "nusa_getLatestBlock", [])
    if not isinstance(value, dict) or not isinstance(value.get("height"), int):
        raise RuntimeError(f"nusa_getLatestBlock invalid committed result on {port}: {str(value)[:250]}")
    return value


class Bench:
    def __init__(self, args):
        self.args = args
        self.bin = os.path.abspath(args.binary_dir) if args.binary_dir else os.path.join(ROOT, "target", args.profile)
        h.BIN = self.bin
        self.results = []
        self.local_timings = []
        self.nonce = 5000
        self.sender_keys = []
        self.sender_addrs = []
        self.sender_pq = []
        self.sender_seq = {}
        self.scratch = tempfile.TemporaryDirectory(prefix="zarax-bench-")

    def db_name(self, suffix):
        # Explicit, fixed scratch namespaces let paired benchmarks share
        # a disposable CI Postgres service without dropping/reusing state.
        ns = self.args.db_namespace
        if ns not in ("", "baseline", "candidate", "baseline_pq", "candidate_pq", "candidate_stress"):
            raise ValueError("invalid benchmark database namespace")
        return f"nusa_bench_{ns + '_' if ns else ''}{suffix}"

    def node_environment(self, name):
        env = {
            "NUSA_NETWORK": "dev",
            "NUSA_PRODUCTION": "false",
            "NUSA_CHAIN_ID": "1313376900",
            "NUSA_MIN_BLOCK_TIME_SECS": "12",
            "NUSA_UPGRADE_STATE_FILE": os.path.join(self.scratch.name, name + "-upgrade.json"),
            # Never inherit an unrelated operator opt-in from the shell.
            "ZARAX_LOCAL_CONSENSUS_TIMINGS": "1" if self.args.consensus_timings else "0",
        }
        return env

    def collect_local_timings(self, topo):
        # Each benchmark process truncates its own fixed-name log at startup.
        # Collect only after it stops, before another scenario can overwrite it.
        count = int(topo[0])
        reports = []
        for i in range(1, count + 1):
            snapshot = latest_local_timing_snapshot(f"/tmp/p4-bench-{count}val-{i}.log")
            reports.append({"node_index": i, "snapshot": snapshot})
        covered = sum(r["snapshot"] is not None for r in reports)
        self.local_timings.append({"topology": topo, "nodes": reports,
                                   "available_nodes": covered})
        print(f"local consensus timings: {topo} snapshots={covered}/{count} "
              "(cumulative, include warmup, last periodic snapshot)", flush=True)

    # ---------- signing (pre-timing) ----------
    def helper(self, name, env):
        e = dict(os.environ); e.update(env)
        out = subprocess.run([os.path.join(self.bin, name)], env=e,
                             capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise RuntimeError(f"{name} failed: {out.stdout} {out.stderr}")
        return out.stdout

    def address_of(self, key_hex):
        out = self.helper("gen_nusa_tx", {"NUSA_PRIVKEY": key_hex, "NUSA_SIG_ALG": "ed25519"})
        for line in out.splitlines():
            if line.startswith("From address:"):
                return line.split(":", 1)[1].strip()
        raise RuntimeError("no address: " + out)

    def hybrid_sender(self, item):
        """Generate a disposable ML-DSA+Ed25519 sender in the mode-0700
        scenario directory. Never print keys or pass a real wallet key."""
        idx, key_hex = item
        key_path = os.path.join(self.scratch.name, f"pq-sender-{idx}.env")
        out = self.helper("gen_nusa_tx", {
            "NUSA_PRIVKEY": key_hex, "NUSA_SIG_ALG": "hybrid",
            "NUSA_KEY_OUT": key_path, "NUSA_PRINT_PRIVATE_KEY": "false"})
        try:
            with open(key_path) as f:
                keys = dict(line.rstrip("\n").split("=", 1) for line in f)
            addr = next((line.split(":", 1)[1].strip() for line in out.splitlines()
                         if line.startswith("From address:")), None)
            pq_pub = next((line.split(":", 1)[1].strip() for line in out.splitlines()
                           if line.startswith("PQ public key:")), None)
            pq_secret = keys.get("NUSA_PQ_PRIVKEY")
            if not addr or not pq_pub or not pq_secret:
                raise RuntimeError("hybrid scratch sender generation was incomplete")
            return addr, {"NUSA_SIG_ALG": "hybrid", "NUSA_PQ_SCHEME": "ml-dsa-44",
                          "NUSA_PQ_PUBKEY": pq_pub, "NUSA_PQ_PRIVKEY": pq_secret}
        finally:
            os.unlink(key_path)

    def presign_module_ops(self, count):
        """count signed /token/transfer alice->bob amount=1, parallel."""
        body = json.dumps({"token_address": "0xTOKEN_DEMO",
                           "from": h.ADDR["alice"], "to": h.ADDR["bob"],
                           "amount": 1}).encode()
        nonces = list(range(self.nonce + 1, self.nonce + 1 + count))
        self.nonce += count
        ts = int(time.time())

        def one(nonce):
            out = self.helper("sign_module_request", {
                "NUSA_PRIVKEY": h.KEYS["alice"], "NUSA_METHOD": "POST",
                "NUSA_PATH": "/token/transfer", "NUSA_BODY": body.decode(),
                "NUSA_NONCE": str(nonce), "NUSA_TIMESTAMP": str(ts)})
            headers = {}
            for line in out.splitlines():
                if line.startswith("x-nusa-") and ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()
            return body, headers
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            return list(ex.map(one, nonces))

    def presign_native_txs(self, count, same_sender=False):
        """count raw txs, sender i%pool -> bob amount=1 fee=1.
        same_sender: all from sender 0 with consecutive sequences
        (sequential-finalized scenario; admission of tx k+1 only
        succeeds after tx k finalizes and bumps the sequence)."""
        jobs = []
        seq0 = self.sender_seq.get(0, 0)
        for i in range(count):
            if same_sender:
                jobs.append((0, seq0 + i))
            else:
                idx = i % SENDER_POOL
                # Batch 77: count may exceed the pool (sustained
                # multi-block runs); each sender's sequence must
                # advance per reuse, not repeat.
                jobs.append((idx, self.sender_seq.get(idx, 0) + i // SENDER_POOL))
        # advance local seq view; corrected after scenario by outcome
        for idx, _ in jobs:
            self.sender_seq[idx] = self.sender_seq.get(idx, 0) + 1

        def one(job):
            idx, seq = job
            signing = self.sender_pq[idx] if self.args.native_signature == "hybrid" else {"NUSA_SIG_ALG": "ed25519"}
            out = self.helper("gen_nusa_tx", {
                "NUSA_PRIVKEY": self.sender_keys[idx],
                "NUSA_TO": h.ADDR["bob"], "NUSA_AMOUNT": "1",
                "NUSA_FEE": "1", "NUSA_SEQUENCE": str(seq), **signing})
            for line in out.splitlines():
                if line.startswith("0x") and len(line.strip()) > 100:
                    return idx, line.strip()
            raise RuntimeError("no raw tx: " + out)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            return list(ex.map(one, jobs))

    # ---------- chain views ----------
    def demo_balance(self, port, addr):
        code, body, _ = http_raw(port, "GET", f"/token/balance/0xTOKEN_DEMO/{addr}")
        if isinstance(body, dict):
            for k in ("balance", "amount"):
                if k in body:
                    return int(body[k])
        raise RuntimeError(f"demo balance shape {body}")

    def snapshot(self, ports):
        tips = [committed_latest(p) for p in ports]
        states = [h.state_hash(p) for p in ports]
        hashes = [s["module_state_hash"] for s in states]
        native = [(committed_balance(p, h.ADDR["alice"]), committed_balance(p, h.ADDR["bob"])) for p in ports]
        demo = [(self.demo_balance(p, h.ADDR["alice"]),
                 self.demo_balance(p, h.ADDR["bob"])) for p in ports]
        return {"tips": tips, "state_hashes": hashes, "states": states,
                "native": native, "demo": demo}

    def wait_converged(self, ports, min_height, timeout=120):
        """Poll tip heights (50ms) until all >= min_height and equal,
        then one full snapshot check. Returns (snapshot, ok, secs)."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                heights = [committed_latest(p)["height"] for p in ports]
                if min(heights) >= min_height and len(set(heights)) == 1:
                    snap = self.snapshot(ports)
                    ok = (len({t["hash"] for t in snap["tips"]}) == 1
                          and len(set(snap["state_hashes"])) == 1
                          and snap["state_hashes"][0]
                          and all(s["module_state_hash"] == s.get("stored_module_state_hash")
                                  and s.get("height") == t["height"]
                                  and s.get("tip_hash") == t["hash"]
                                  and s.get("merkle_root_committed") is True
                                  for s, t in zip(snap["states"], snap["tips"]))
                          and len(set(snap["native"])) == 1
                          and len(set(snap["demo"])) == 1)
                    if ok:
                        return snap, True, time.monotonic() - t0
            except Exception:
                pass
            time.sleep(0.05)
        return self.snapshot(ports), False, time.monotonic() - t0

    # ---------- scenarios ----------
    def run_module(self, topo, ports, conc, count):
        presigned = self.presign_module_ops(count)
        before = self.snapshot(ports)
        h0 = before["tips"][0]["height"]
        bob0 = before["demo"][0][1]
        results = [None] * count

        def submit(i):
            body, headers = presigned[i]
            port = ports[i % len(ports)]
            t0 = time.monotonic()
            try:
                code, resp, hdrs = http_raw(port, "POST", "/token/transfer", body, headers)
                err = resp.get("error") if isinstance(resp, dict) else str(resp)
                results[i] = {"t0": t0, "t1": time.monotonic(), "code": code,
                              "error": err,
                              "height": int(hdrs["x-nusa-block-height"]) if hdrs.get("x-nusa-block-height") else None}
            except Exception as e:
                results[i] = {"t0": t0, "t1": time.monotonic(), "code": 0, "error": str(e), "height": None}

        t_start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
            list(ex.map(submit, range(count)))
        t_submitted = time.monotonic()
        target_h = max([r["height"] or h0 for r in results] + [h0])
        snap, converged, conv_secs = self.wait_converged(ports, target_h)
        t_end = time.monotonic()
        bob1 = snap["demo"][0][1]
        finalized_success = bob1 - bob0
        resp_ok = sum(1 for r in results if r["code"] == 200 and not r["error"])
        resp_failed_receipt = sum(1 for r in results if r["code"] == 200 and r["error"])
        resp_pending = sum(1 for r in results if r["code"] == 202)
        rejected = count - resp_ok - resp_failed_receipt - resp_pending
        unresolved = count - finalized_success - resp_failed_receipt - rejected
        lat = [(r["t1"] - r["t0"]) * 1000 for r in results if r["code"] == 200]
        return self.record(topo, "module", conc, count, finalized_success,
                           resp_failed_receipt, rejected, unresolved,
                           t_start, t_end, h0, snap["tips"][0]["height"],
                           lat, converged, resp_pending,
                           submit_secs=t_submitted - t_start)

    def run_native(self, topo, ports, conc, count):
        presigned = self.presign_native_txs(count, same_sender=(conc == 1))
        before = self.snapshot(ports)
        h0 = before["tips"][0]["height"]
        bob0 = before["native"][0][1]
        results = [None] * count
        admitted = [0]
        lock = __import__("threading").Lock()
        # Track every timed attempt rather than hiding transient RPC errors
        # behind the final retry. Per-index data has a single writer at a
        # time because each retry wave waits for its predecessors to finish.
        attempts = [0] * count
        first_submit = [None] * count
        first_failed = [False] * count
        rpc_durations = [[] for _ in range(count)]
        wave_metrics = []

        def submit(i):
            idx, raw = presigned[i]
            # Sequential scenario submits to one node: admission checks
            # sequence against that node's applied state, and a lagging
            # peer would reject a valid next-sequence tx.
            # Sustained waves also admit via one node: peers lag
            # the sequence bump and would reject valid next txs.
            port = ports[0] if conc == 1 or count > SENDER_POOL else ports[i % len(ports)]
            t0 = time.monotonic()
            attempts[i] += 1
            if first_submit[i] is None:
                first_submit[i] = t0
            try:
                body = h.rpc(port, "nusa_sendRawTx", [raw])
                ok = bool(body.get("result")) and not body.get("error")
                t1 = time.monotonic()
                results[i] = {"t0": first_submit[i], "t1": t1, "ok": ok,
                              "hash": body.get("result") if ok else None,
                              "error": body.get("error"), "sender": idx}
                if ok:
                    with lock:
                        admitted[0] += 1
            except Exception as e:
                t1 = time.monotonic()
                results[i] = {"t0": first_submit[i], "t1": t1, "ok": False,
                              "error": str(e), "sender": idx}
            finally:
                rpc_durations[i].append((t1 - t0) * 1000)
                if attempts[i] == 1:
                    first_failed[i] = not results[i]["ok"]

        # Finalization monitor: bob balance crossing times (50ms poll).
        crossings = []
        stop = __import__("threading").Event()

        def monitor():
            last = 0
            while not stop.is_set():
                try:
                    delta = committed_balance(ports[0], h.ADDR["bob"]) - bob0
                    if delta > last:
                        crossings.append((time.monotonic(), delta))
                        last = delta
                except Exception:
                    pass
                time.sleep(0.05)

        mon = __import__("threading").Thread(target=monitor, daemon=True)
        t_start = time.monotonic()
        mon.start()
        if conc == 1:
            # Sequential-finalized: submit one, wait until bob's
            # balance shows it finalized, then submit the next
            # (same sender, consecutive sequences).
            for i in range(count):
                # Balance reads on the receiving node can observe an
                # in-progress speculative/apply transaction, so the
                # wait below can return before the sequence bump is
                # committed and the next tx is admission-rejected
                # for sequence mismatch. A real sequential client
                # retries the same signed tx; do that (elapsed
                # includes retries). Baseline finalization was slow
                # enough that this never triggered there.
                for _attempt in range(200):
                    before_admitted = admitted[0]
                    submit(i)
                    if admitted[0] > before_admitted:
                        break
                    time.sleep(0.05)
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if committed_balance(ports[0], h.ADDR["bob"]) - bob0 >= admitted[0]:
                        break
                    time.sleep(0.02)
        else:
            # Batch 77 sustained mode: admission requires the
            # exact current sequence, so one sender contributes
            # at most one admitted tx per block. Submit in
            # waves of SENDER_POOL and wait for each wave to
            # finalize before the next, measuring finalized TPS
            # across multiple canonical 12s blocks instead of a
            # single-block burst.
            for wave_start in range(0, count, SENDER_POOL):
                wave = range(wave_start, min(count, wave_start + SENDER_POOL))
                wave_height0 = committed_latest(ports[0])["height"]
                wave_start_time = time.monotonic()
                with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                    list(ex.map(submit, wave))
                # Balance can observe finalization before the
                # sequence bump commits on the admission node;
                # a real client retries the same signed tx.
                for _attempt in range(40):
                    failed = [i for i in wave if not results[i]["ok"]]
                    if not failed:
                        break
                    time.sleep(0.25)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                        list(ex.map(submit, failed))
                # Batch 85: balance reads can observe speculative
                # (unfinalized) execution, which let later waves
                # pile into the same height at 800/block and
                # livelock view changes. Wait for an actual new
                # converged height plus the balance delta before
                # admitting the next wave.
                admission_done = time.monotonic()
                deadline = admission_done + 240
                converged_wave = False
                while time.monotonic() < deadline:
                    if committed_balance(ports[0], h.ADDR["bob"]) - bob0 >= admitted[0]:
                        _, converged_wave, _ = self.wait_converged(
                            ports, wave_height0 + 1, timeout=5)
                        if converged_wave:
                            break
                    time.sleep(0.05)
                if not converged_wave:
                    stop.set()
                    mon.join(timeout=1)
                    raise RuntimeError(f"{topo} wave {wave_start} did not reach a committed converged height")
                wave_metrics.append({
                    "wave": len(wave_metrics) + 1, "submitted": len(wave),
                    "admitted": sum(bool(results[i]["ok"]) for i in wave),
                    "attempts": sum(attempts[i] for i in wave),
                    "admission_wall_s": round(admission_done - wave_start_time, 3),
                    "post_admission_convergence_s": round(time.monotonic() - admission_done, 3),
                })
        t_submitted = time.monotonic()
        # Wait until bob delta == admitted (all admitted finalized) or timeout.
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if committed_balance(ports[0], h.ADDR["bob"]) - bob0 >= admitted[0]:
                break
            time.sleep(0.05)
        snap, converged, conv_secs = self.wait_converged(
            ports, committed_latest(ports[0])["height"])
        t_end = time.monotonic()
        stop.set()
        mon.join(timeout=1)
        finalized_success = snap["native"][0][1] - bob0
        # On every node, verify every admitted hash reached a matching
        # committed successful receipt. This untimed audit never inflates TPS.
        admitted_rows = [r for r in results if r["ok"]]
        hashes = [r["hash"] for r in admitted_rows]
        receipt_ok = len(set(hashes)) == len(hashes)
        if receipt_ok:
            def verify(item):
                port, r = item
                row = committed_rpc_result(port, "nusa_getTx", [r["hash"]])
                return receipt_matches(row, r["hash"], self.sender_addrs[r["sender"]],
                                       h.ADDR["bob"], snap["tips"][0]["height"])
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
                    receipt_ok = all(ex.map(verify, ((p, r) for p in ports for r in admitted_rows)))
            except Exception:
                receipt_ok = False
        converged = converged and receipt_ok
        print(f"native receipt verification: {len(hashes)} hashes across {len(ports)} nodes, ok={receipt_ok}", flush=True)
        if not crossings or crossings[-1][1] < finalized_success:
            crossings.append((t_end, finalized_success))
        rejected = count - admitted[0]
        unresolved = admitted[0] - finalized_success
        # Correct local sender seq view for rejected/unresolved txs.
        for r in results:
            if not r["ok"]:
                self.sender_seq[r["sender"]] -= 1
        # Approx latency: k-th admitted (by submit start) finalizes at
        # the crossing where cumulative delta first exceeds k.
        lat = []
        ok_sorted = sorted([r for r in results if r["ok"]], key=lambda r: r["t0"])
        for k, r in enumerate(ok_sorted):
            for tc, delta in crossings:
                if delta > k:
                    if tc >= r["t0"]:
                        lat.append((tc - r["t0"]) * 1000)
                    break
        durations = [d for samples in rpc_durations for d in samples]
        details = {
            "sender_pool": SENDER_POOL,
            "native_signature": self.args.native_signature,
            "rpc_attempts": sum(attempts),
            "rpc_retries": sum(max(0, n - 1) for n in attempts),
            "first_attempt_failures": sum(first_failed),
            "rpc_latency_p95_ms": round(pct(durations, .95), 1) if durations else None,
            "finalization_latency_samples": len(lat),
            "finalization_latency_method": "approximate_ordered_balance_crossings_from_first_attempt",
            "waves": wave_metrics,
        }
        return self.record(topo, "native", conc, count, finalized_success,
                           0, rejected, unresolved, t_start, t_end, h0,
                           snap["tips"][0]["height"], lat, converged, 0,
                           submit_secs=t_submitted - t_start, details=details)

    def record(self, topo, kind, conc, submitted, finalized, failed_receipt,
               rejected, unresolved, t_start, t_end, h0, h1, lat_ms,
               converged, resp_pending, submit_secs, details=None):
        elapsed = t_end - t_start
        blocks = max(0, h1 - h0)
        rec = {
            "topology": topo, "kind": kind, "concurrency": conc,
            "submitted": submitted, "finalized": finalized,
            "finalized_failed_receipt": failed_receipt,
            "admission_rejected": rejected, "unresolved": unresolved,
            "pending_202": resp_pending,
            "elapsed_s": round(elapsed, 3),
            "submit_phase_s": round(submit_secs, 3),
            "finalized_tps": round(finalized / elapsed, 2) if elapsed else None,
            "blocks": blocks,
            "ops_per_block": round(finalized / blocks, 2) if blocks else None,
            "block_interval_s": round(elapsed / blocks, 3) if blocks else None,
            "latency_p50_ms": round(pct(lat_ms, 0.50), 1) if lat_ms else None,
            "latency_p95_ms": round(pct(lat_ms, 0.95), 1) if lat_ms else None,
            "latency_p99_ms": round(pct(lat_ms, 0.99), 1) if lat_ms else None,
            "converged_all_nodes": converged,
            "accounting_ok": (min(finalized, failed_receipt, rejected, unresolved) >= 0
                              and submitted == finalized + failed_receipt
                              + rejected + unresolved),
        }
        if details is not None:
            rec.update(details)
            print(f"admission telemetry: {details['rpc_attempts']} attempts, "
                  f"{details['rpc_retries']} retries, "
                  f"{details['first_attempt_failures']} first-attempt failures, "
                  f"p95 RPC {details['rpc_latency_p95_ms']}ms, "
                  f"latency samples {details['finalization_latency_samples']}/{finalized}", flush=True)
        self.results.append(rec)
        print(f"{topo:6} {kind:6} conc={conc:<4} sub={submitted:<4} "
              f"fin={finalized:<4} rej={rejected} unres={unresolved} "
              f"elapsed={elapsed:7.2f}s TPS={rec['finalized_tps']:>8} "
              f"blocks={blocks:<4} ops/blk={rec['ops_per_block']} "
              f"blk_int={rec['block_interval_s']}s "
              f"p50={rec['latency_p50_ms']}ms p95={rec['latency_p95_ms']}ms p99={rec['latency_p99_ms']}ms "
              f"conv={converged} acct={rec['accounting_ok']}", flush=True)
        return rec

    # ---------- topology boot ----------
    def genesis(self):
        parts = [f"{h.ADDR['alice']}=10000000000000000",
                 f"{h.ADDR['bob']}=10000000000000000"]
        parts += [f"{addr}=1000000000000000" for name, addr in h.ADDR.items()
                  if name.startswith("val")]
        parts += [f"{a}=1000000" for a in self.sender_addrs]
        return ",".join(parts)

    def boot_single(self):
        h.fresh_dbs([self.db_name("single")])
        self.nonce = 5000
        self.sender_seq = {}
        h.start_node("bench-single", 18660, self.db_name("single"), {
            **self.node_environment("bench-single"),
            "GENESIS_ALLOCATIONS": self.genesis(),
            "MODULE_OP_WAIT_SECS": "60",
            "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
            "EPOCH_BLOCKS": "100",
        })
        return [18660]

    def boot_3val(self, tamper_val1=False, count=3):
        if count not in (3, 4):
            raise ValueError("unsupported validator count")
        indices = range(1, count + 1)
        h.fresh_dbs([self.db_name(f"{count}val_{i}") for i in indices])
        self.nonce = 5000
        self.sender_seq = {}
        ports = [18660 + i for i in indices]
        p2p = [30420 + i for i in indices]
        validators = ",".join(h.ADDR[f"val{i}"] for i in indices)
        for i in indices:
            env = {
                **self.node_environment(f"bench-{count}val-{i}"),
                "GENESIS_ALLOCATIONS": self.genesis(),
                "VALIDATORS": validators,
                "VALIDATOR_PRIVKEY": h.KEYS[f"val{i}"],
                "NODE_ID": f"val{i}",
                "P2P_LISTEN": f"127.0.0.1:{p2p[i-1]}",
                "P2P_PEERS": ",".join(f"127.0.0.1:{p}" for j, p in enumerate(p2p, 1) if j != i),
                "MODULE_OP_WAIT_SECS": "60",
                "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
                "EPOCH_BLOCKS": "100",
                # Batch 76: production-mode nodes (VALIDATORS
                # set) refuse to boot without an upgrade admin
                # pubkey; use the local sandbox alice test key's
                # public key (never a real admin key).
                "NUSA_UPGRADE_ADMIN_PUBKEY":
                    "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
            }
            if tamper_val1 and i == 1:
                env["NUSA_TAMPER_POST_STATE_HASH"] = "1"
            h.start_node(f"bench-{count}val-{i}", ports[i-1], self.db_name(f"{count}val_{i}"), env)
        time.sleep(3)
        return ports

    def setup_token_and_warmup(self, ports):
        # token/create + 1 warmup transfer + 1 warmup native tx.
        self.nonce += 1
        body = json.dumps({"creator": h.ADDR["alice"], "name": "Demo",
                           "symbol": "DEMO", "total_supply": 100000000,
                           "token_type": "ERC20"}).encode()
        hdr = h.sign_headers(h.KEYS["alice"], "/token/create", body, nonce=self.nonce)
        code, resp, _ = http_raw(ports[0], "POST", "/token/create", body, hdr)
        assert code == 200 and not (isinstance(resp, dict) and resp.get("error")), (code, resp)
        self.run_module_warmup(ports)
        # warmup native: sender 0 seq 0
        raw = self.presign_native_txs(1)
        bob0 = committed_balance(ports[0], h.ADDR["bob"])
        body = h.rpc(ports[0], "nusa_sendRawTx", [raw[0][1]])
        assert body.get("result"), body
        deadline = time.time() + 60
        while committed_balance(ports[0], h.ADDR["bob"]) <= bob0 and time.time() < deadline:
            time.sleep(0.05)
        snap, ok, _ = self.wait_converged(ports, committed_latest(ports[0])["height"])
        assert ok, snap
        print(f"setup+warmup done height={snap['tips'][0]['height']}", flush=True)

    def run_module_warmup(self, ports):
        presigned = self.presign_module_ops(1)
        body, headers = presigned[0]
        code, resp, _ = http_raw(ports[0], "POST", "/token/transfer", body, headers)
        assert code == 200 and not resp.get("error"), (code, resp)

    def stop_nodes(self):
        for name, p in reversed(h.procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except Exception:
                    p.kill()
        h.procs.clear()
        time.sleep(1)

    def count_for(self, conc):
        # Batch 85: explicit count for sustained multi-block runs
        # (e.g. TPS_SENDER_POOL=800 --count 2400 = 3 waves/blocks).
        if getattr(self.args, "count", 0):
            return self.args.count
        if self.args.quick:
            return 5 if conc == 1 else min(conc, 50)
        return 10 if conc == 1 else max(100, conc)

    def run(self):
        if "4val" in self.args.topologies.split(","):
            h.KEYS["val4"] = (bytes([6]) * 32).hex()
        for name, key in h.KEYS.items():
            h.ADDR[name] = self.address_of(key)
        # sender pool keys: deterministic, distinct from named keys
        self.sender_keys = [(bytes([100 + (i % 100)]) * 31 + bytes([i // 100 + 7])).hex()
                            for i in range(SENDER_POOL)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            if self.args.native_signature == "hybrid":
                senders = list(ex.map(self.hybrid_sender, enumerate(self.sender_keys)))
                self.sender_addrs = [item[0] for item in senders]
                self.sender_pq = [item[1] for item in senders]
            else:
                self.sender_addrs = list(ex.map(self.address_of, self.sender_keys))
        assert len(set(self.sender_addrs)) == SENDER_POOL
        h.ensure_postgres()
        try:
            if self.args.tamper_check:
                return self.run_tamper_check()
            for topo in self.args.topologies.split(","):
                ports = self.boot_single() if topo == "single" else self.boot_3val(count=int(topo[0]))
                try:
                    self.setup_token_and_warmup(ports)
                    for kind in self.args.kinds.split(","):
                        for conc in [int(c) for c in self.args.concurrencies.split(",")]:
                            count = self.count_for(conc)
                            if kind == "module":
                                self.run_module(topo, ports, conc, count)
                            else:
                                self.run_native(topo, ports, conc, count)
                finally:
                    self.stop_nodes()
                if self.args.consensus_timings:
                    self.collect_local_timings(topo)
        finally:
            self.stop_nodes()
            h.stop_postgres()
            self.scratch.cleanup()
        print("\n| topology | kind | conc | submitted | finalized | elapsed_s | finalized TPS | ops/block | block interval s | p50 ms | p95 ms | converged |")
        print("|---|---|---|---|---|---|---|---|---|---|---|---|")
        for r in self.results:
            print(f"| {r['topology']} | {r['kind']} | {r['concurrency']} | {r['submitted']} | "
                  f"{r['finalized']} | {r['elapsed_s']} | {r['finalized_tps']} | {r['ops_per_block']} | "
                  f"{r['block_interval_s']} | {r['latency_p50_ms']} | {r['latency_p95_ms']} | {r['converged_all_nodes']} |")
        bad = [r for r in self.results
               if not r["converged_all_nodes"] or not r["accounting_ok"] or r["unresolved"]
               or (self.args.strict and (r["admission_rejected"] or r["finalized_failed_receipt"]
                                        or r["finalized"] != r["submitted"]))]
        print(f"\nlabel={self.args.label} profile={self.args.profile} "
              f"scenarios={len(self.results)} bad={len(bad)}")
        if self.args.out:
            with open(self.args.out, "w") as f:
                output = {"label": self.args.label, "profile": self.args.profile,
                           "sender_pool": SENDER_POOL, "native_signature": self.args.native_signature,
                           "binary_sha256": {name: sha256_file(os.path.join(self.bin, name))
                                             for name in ("nusa-node", "gen_nusa_tx", "sign_module_request")},
                           "results": self.results}
                if self.args.consensus_timings:
                    output["local_consensus_timings"] = {
                        "scope": "per-process cumulative attempts including warmup/rejected/cancelled; last periodic snapshot may omit final work; nested stages overlap",
                        "topologies": self.local_timings,
                    }
                json.dump(output, f, indent=1)
            print("wrote", self.args.out)
        return 1 if bad else 0

    def run_tamper_check(self):
        ports = self.boot_3val(tamper_val1=True)
        try:
            self.setup_token_and_warmup(ports)
            rec = self.run_module("3val-tamper", ports, 50, 50)
            logs = ""
            for name in ("bench-val2", "bench-val3"):
                try:
                    logs += open(f"/tmp/p4-{name}.log").read()
                except OSError:
                    pass
            rejected_tamper = "post-state hash mismatch" in logs
            print(f"tamper-check: finalized={rec['finalized']}/50 "
                  f"converged={rec['converged_all_nodes']} "
                  f"mismatch_rejections_logged={rejected_tamper}")
            ok = (rec["finalized"] == 50 and rec["converged_all_nodes"]
                  and rejected_tamper and rec["unresolved"] == 0)
            print("TAMPER-CHECK", "PASS" if ok else "FAIL")
            return 0 if ok else 1
        finally:
            self.stop_nodes()


def main(postgres_config=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="release", choices=["release", "debug"])
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--binary-dir", default="", help="explicit prebuilt scratch binary directory (requires --skip-build)")
    ap.add_argument("--db-namespace", choices=("", "baseline", "candidate", "baseline_pq", "candidate_pq", "candidate_stress"), default="",
                    help="isolate paired scratch databases; no existing database is dropped")
    ap.add_argument("--ci-postgres", action="store_true",
                    help="use fixed dedicated scratch Actions service (no DROP)")
    ap.add_argument("--native-signature", choices=("ed25519", "hybrid"), default="ed25519",
                    help="native transfer signature family; hybrid uses disposable Ed25519+ML-DSA-44 keys")
    ap.add_argument("--strict", action="store_true",
                    help="require every submitted transaction to finalize successfully")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--topologies", default="single,3val")
    ap.add_argument("--kinds", default="module,native")
    ap.add_argument("--concurrencies", default="1,10,50,100,200")
    ap.add_argument("--count", type=int, default=0,
                    help="override ops per scenario (sustained runs)")
    ap.add_argument("--label", default="run")
    ap.add_argument("--out", default="")
    ap.add_argument("--tamper-check", action="store_true")
    ap.add_argument("--consensus-timings", action="store_true",
                    help="opt in to bounded private phase diagnostics on a dedicated local multi-validator audit")
    args = ap.parse_args()
    if (not set(args.topologies.split(",")) <= {"single", "3val", "4val"}
            or not set(args.kinds.split(",")) <= {"module", "native"}
            or not 1 <= SENDER_POOL <= 2500 or args.count < 0
            or any(not 1 <= int(c) <= 800 for c in args.concurrencies.split(","))):
        ap.error("invalid topology, kind, sender pool, count or concurrency")
    if args.consensus_timings and (postgres_config is None or args.ci_postgres
                                  or args.tamper_check or "single" in args.topologies.split(",")):
        ap.error("--consensus-timings requires dedicated local multi-validator audit")
    if args.native_signature == "hybrid" and (args.kinds != "native" or args.tamper_check):
        ap.error("hybrid workload requires --kinds native and no tamper-check")
    if args.binary_dir:
        if not args.skip_build:
            ap.error("--binary-dir requires --skip-build")
        if any(not os.path.isfile(os.path.join(args.binary_dir, name))
               or not os.access(os.path.join(args.binary_dir, name), os.X_OK)
               for name in ("nusa-node", "gen_nusa_tx", "sign_module_request")):
            ap.error("missing executable in --binary-dir")
    if args.db_namespace and (postgres_config is None and not args.ci_postgres):
        ap.error("--db-namespace requires isolated scratch Postgres")
    if postgres_config is not None:
        if args.ci_postgres:
            ap.error("cannot combine CI and dedicated local cluster")
        postgres_config()
    elif args.ci_postgres:
        configure_ci_postgres()
    if not args.skip_build:
        cmd = [os.path.expanduser("~/.cargo/bin/cargo"), "build", "--bins"]
        if args.profile == "release":
            cmd.insert(2, "--release")
        print("building:", " ".join(cmd), flush=True)
        t0 = time.time()
        env = dict(os.environ, CARGO_BUILD_JOBS="2")
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        print(f"build done in {time.time()-t0:.1f}s", flush=True)
    return Bench(args).run()


if __name__ == "__main__":
    sys.exit(main())
