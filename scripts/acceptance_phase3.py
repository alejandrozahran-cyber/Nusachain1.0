#!/usr/bin/env python3
"""Phase 3 acceptance: signed module auth + 3-node P2P/BFT quorum + sync.

Assumes: cargo build done (target/debug/nusa-node, gen_nusa_tx,
sign_module_request), portable Postgres running on 127.0.0.1:55433 with
fresh DBs nusa_p3_1/2/3, nusa_p3_single, nusa_p3_bad and user `nusa`
(trust auth). Local sandbox only. Prints PASS/FAIL per check and exits
non-zero on any failure.
"""
import json, os, subprocess, sys, time, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target/debug")
PG = "postgres://nusa@127.0.0.1:55433"

# Deterministic dev keys (local acceptance only, never real funds).
KEYS = {name: (bytes([i]) * 32).hex() for i, name in
        enumerate(["alice", "bob", "val1", "val2", "val3"], start=1)}
ADDR = {}
procs = []
results = []

def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")

def run_helper(bin_name, env):
    e = dict(os.environ); e.update(env)
    out = subprocess.run([os.path.join(BIN, bin_name)], env=e,
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError(f"{bin_name} failed: {out.stdout} {out.stderr}")
    return out.stdout

def address_of(key_hex):
    out = run_helper("gen_nusa_tx", {"NUSA_PRIVKEY": key_hex})
    for line in out.splitlines():
        if line.startswith("From address:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError("no address in gen_nusa_tx output: " + out)

def sign_headers(key_hex, path, body: bytes, nonce):
    out = run_helper("sign_module_request", {
        "NUSA_PRIVKEY": key_hex, "NUSA_METHOD": "POST", "NUSA_PATH": path,
        "NUSA_BODY": body.decode(), "NUSA_NONCE": str(nonce),
        "NUSA_TIMESTAMP": str(int(time.time())),
    })
    headers = {}
    for line in out.splitlines():
        if line.startswith("x-nusa-") and ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    if len(headers) < 5:
        raise RuntimeError("sign helper output missing headers: " + out)
    return headers

def http(port, method, path, body=None, headers=None):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                 method=method, headers=headers or {})
    if data:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"null")
        except Exception:
            return e.code, raw.decode(errors="replace")

def rpc(port, method, params):
    _, body = http(port, "POST", "/", {"jsonrpc": "2.0", "method": method,
                                       "params": params, "id": 1})
    return body

def balance(port, addr):
    return int(rpc(port, "nusa_getBalance", [addr])["result"])

def latest(port):
    return rpc(port, "nusa_getLatestBlock", [])["result"]

def wait_health(port, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            code, _ = http(port, "GET", "/health")
            if code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False

def wait_height(port, height, timeout=30):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            last = latest(port)
            if last and last["height"] >= height:
                return last
        except Exception:
            pass
        time.sleep(0.3)
    return last

def start_node(name, rpc_port, db, extra_env):
    env = dict(os.environ)
    env.update({
        "DATABASE_URL": f"{PG}/{db}",
        "GO_EVENT_URL": "off",
        "RPC_PORT": str(rpc_port),
        "RPC_BIND": "127.0.0.1",
        "FAUCET_ENABLED": "true",
        "FAUCET_COOLDOWN_SECS": "0",
    })
    env.update(extra_env)
    log = open(f"/tmp/p3-{name}.log", "wb")
    p = subprocess.Popen([os.path.join(BIN, "nusa-node")], cwd=ROOT, env=env,
                         stdout=log, stderr=subprocess.STDOUT)
    procs.append((name, p))
    if not wait_health(rpc_port):
        raise RuntimeError(f"node {name} did not become healthy; see /tmp/p3-{name}.log")
    print(f"node {name} up rpc={rpc_port} db={db}")
    return p

def signed_tx(key_hex, to, amount, sequence):
    out = run_helper("gen_nusa_tx", {
        "NUSA_PRIVKEY": key_hex, "NUSA_TO": to, "NUSA_AMOUNT": str(amount),
        "NUSA_FEE": "1000", "NUSA_SEQUENCE": str(sequence)})
    lines = out.splitlines()
    return lines[lines.index("Raw tx hex:") + 1].strip()

def main():
    for name, key in KEYS.items():
        ADDR[name] = address_of(key)
    print("addresses:", json.dumps(ADDR, indent=1))
    validators = ",".join(ADDR[f"val{i}"] for i in (1, 2, 3))
    genesis = f"{ADDR['alice']}=10000000000000000,{ADDR['bob']}=10000000000000000"

    # ---------- single-node regression + auth ----------
    start_node("single", 18545, "nusa_p3_single", {"GENESIS_ALLOCATIONS": genesis})
    check("single genesis tip", latest(18545)["height"] == 0, str(latest(18545)))
    # token create (any valid signer) then transfer (actor=from)
    body = json.dumps({"creator": ADDR["alice"], "name": "Demo", "symbol": "DEMO", "total_supply": 5000,
                       "token_type": "ERC20"}).encode()
    code, _ = http(18545, "POST", "/token/create", body)
    check("auth: unsigned module request rejected", code == 401, f"code={code}")
    hdr = sign_headers(KEYS["alice"], "/token/create", body, nonce=1001)
    code, resp = http(18545, "POST", "/token/create", body, hdr)
    check("auth: signed token/create ok", code == 200, f"code={code} resp={resp}")
    # replay same headers/body
    code, _ = http(18545, "POST", "/token/create", body, hdr)
    check("auth: replayed nonce rejected", code == 401, f"code={code}")
    # tampered body with valid headers for other body
    tampered = json.dumps({"creator": ADDR["alice"], "name": "Evil", "symbol": "EVIL", "total_supply": 1,
                           "token_type": "ERC20"}).encode()
    hdr2 = sign_headers(KEYS["alice"], "/token/create", body, nonce=1002)
    code, _ = http(18545, "POST", "/token/create", tampered, hdr2)
    check("auth: tampered body rejected", code == 401, f"code={code}")
    # wrong signer: bob signs transfer from alice
    tbody = json.dumps({"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
                        "to": ADDR["bob"], "amount": 2000}).encode()
    hdr3 = sign_headers(KEYS["bob"], "/token/transfer", tbody, nonce=1003)
    code, resp = http(18545, "POST", "/token/transfer", tbody, hdr3)
    check("auth: wrong signer rejected 403", code == 403, f"code={code} resp={resp}")
    hdr4 = sign_headers(KEYS["alice"], "/token/transfer", tbody, nonce=1004)
    code, resp = http(18545, "POST", "/token/transfer", tbody, hdr4)
    check("auth: signed transfer ok", code == 200, f"code={code} resp={resp}")
    code, bal = http(18545, "GET", f"/token/balance/0xTOKEN_DEMO/{ADDR['bob']}")
    check("module flow: bob DEMO balance", code == 200 and "2000" in json.dumps(bal),
          f"code={code} bal={bal}")
    # native tx sequential after module-op blocks (phase 4: signed module
    # ops are log entries in blocks, so token create+transfer = blocks 1-2
    # and the native tx lands in block 3)
    raw = signed_tx(KEYS["alice"], ADDR["bob"], 500_000_000_000, 0)
    resp = rpc(18545, "nusa_sendRawTx", [raw])
    check("single: sendRawTx accepted", "result" in resp and resp.get("result"),
          str(resp)[:160])
    tip = wait_height(18545, 3)
    block2_hash = rpc(18545, "nusa_getBlock", [2])["result"]["hash"]
    block1 = rpc(18545, "nusa_getBlock", [1])["result"]
    genesis_hash = rpc(18545, "nusa_getBlock", [0])["result"]["hash"]
    check("single: blocks sequential, prev_hash linked",
          tip["height"] == 3 and tip["prev_hash"] == block2_hash
          and block1["prev_hash"] == genesis_hash, str(tip))

    # ---------- 3-node consensus ----------
    ports = [18551, 18552, 18553]
    p2p = [30311, 30312, 30313]
    nodes = []
    for i in (1, 2, 3):
        peers = ",".join(f"127.0.0.1:{p}" for j, p in enumerate(p2p, 1) if j != i)
        nodes.append(start_node(f"val{i}", ports[i-1], f"nusa_p3_{i}", {
            "GENESIS_ALLOCATIONS": genesis,
            "VALIDATORS": validators,
            "VALIDATOR_PRIVKEY": KEYS[f"val{i}"],
            "NODE_ID": f"val{i}",
            "P2P_LISTEN": f"127.0.0.1:{p2p[i-1]}",
            "P2P_PEERS": peers,
            "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
        }))
    time.sleep(3)
    for i, port in enumerate(ports, 1):
        code, st = http(port, "GET", "/p2p/status")
        check(f"p2p: val{i} peers connected", code == 200 and st.get("peers_connected", 0) >= 2,
              f"peers={st.get('peers_connected')}")
    # proposer for height1 round0 = validators[(1+0)%3] = val2; submit to val1 (non-proposer)
    raw = signed_tx(KEYS["alice"], ADDR["bob"], 700_000_000_000, 0)
    resp = rpc(ports[0], "nusa_sendRawTx", [raw])
    check("consensus: tx submitted to non-proposer", bool(resp.get("result")), str(resp)[:120])
    tips = [wait_height(p, 1, 30) for p in ports]
    check("consensus: all 3 nodes height 1 same hash",
          all(t and t["height"] == 1 for t in tips) and len({t["hash"] for t in tips}) == 1,
          str(tips))
    bals = [balance(p, ADDR["bob"]) for p in ports]
    check("consensus: bob balance same on all nodes",
          len(set(bals)) == 1 and bals[0] == 10_000_000_000_000_000 + 700_000_000_000,
          str(bals))

    # kill val3 -> chain continues 2-of-3 (height2 proposer round0 = val3, view-change to val1)
    nodes[2].terminate(); nodes[2].wait(timeout=10)
    print("val3 stopped")
    raw = signed_tx(KEYS["alice"], ADDR["bob"], 100_000_000_000, 1)
    resp = rpc(ports[0], "nusa_sendRawTx", [raw])
    check("2-of-3: tx submitted", bool(resp.get("result")), str(resp)[:120])
    tips = [wait_height(p, 2, 40) for p in ports[:2]]
    check("2-of-3: height 2 finalized same hash",
          all(t and t["height"] == 2 for t in tips) and tips[0]["hash"] == tips[1]["hash"],
          str(tips))

    # restart val3 -> syncs missing block
    peers = ",".join(f"127.0.0.1:{p}" for p in p2p[:2])
    start_node("val3b", ports[2], "nusa_p3_3", {
        "GENESIS_ALLOCATIONS": genesis, "VALIDATORS": validators,
        "VALIDATOR_PRIVKEY": KEYS["val3"], "NODE_ID": "val3",
        "P2P_LISTEN": f"127.0.0.1:{p2p[2]}", "P2P_PEERS": peers,
        "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
    })
    tip3 = wait_height(ports[2], 2, 40)
    check("rejoin sync: val3 reaches height 2 same hash",
          bool(tip3) and tip3["height"] == 2 and tip3["hash"] == tips[0]["hash"], str(tip3))
    check("rejoin sync: bob balance on val3",
          balance(ports[2], ADDR["bob"]) == balance(ports[0], ADDR["bob"]),
          f"{balance(ports[2], ADDR['bob'])} vs {balance(ports[0], ADDR['bob'])}")

    # mismatched genesis peer rejected
    start_node("bad", 18554, "nusa_p3_bad", {
        "GENESIS_ALLOCATIONS": genesis, "VALIDATORS": validators,
        "NODE_ID": "badgenesis", "P2P_LISTEN": "127.0.0.1:30314",
        "P2P_PEERS": f"127.0.0.1:{p2p[0]}",
        "NUSA_GENESIS_HASH": "0x" + "ab" * 32,
    })
    time.sleep(4)
    bad_tip = latest(18554)
    with open("/tmp/p3-bad.log", errors="replace") as f:
        bad_log = f.read()
    with open("/tmp/p3-val1.log", errors="replace") as f:
        val1_log = f.read()
    check("genesis mismatch: bad node stays height 0, rejection logged",
          bad_tip["height"] == 0 and "genesis mismatch" in (bad_log + val1_log),
          f"bad_tip={bad_tip}")

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for name, p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except Exception:
                    p.kill()
        print("all nodes stopped")
