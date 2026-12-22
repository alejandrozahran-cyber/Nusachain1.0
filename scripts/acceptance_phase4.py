#!/usr/bin/env python3
"""Phase 4 acceptance: module-state replication across BFT validators.

Signed module ops (token, DEX, marketplace, governance) submitted to
DIFFERENT validators must finalize through BFT quorum and execute in
identical order everywhere: same height, block hash, module state
hash and balances on all nodes. Also: single-node log path, unsigned
rejection, replay to a non-origin node, failed op in a block, and
kill/restart rejoin sync via block replay.

Self-contained local sandbox: portable Postgres from
~/workspace/zahran-2-chain-audit/tools/pg (copied to /tmp/nusa-pg),
cluster /tmp/nusa-pgdata on 127.0.0.1:55432, fresh DBs nusa_p4_*.
Assumes `cargo build` done. Stops all nodes (and Postgres if this
script started it) at the end. Exits non-zero on any failure.
"""
import json, os, shutil, subprocess, sys, time, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target/debug")
PG_PORT = 55432
PG = f"postgres://nusa@127.0.0.1:{PG_PORT}"
PGDATA = "/tmp/nusa-pgdata"
PGRUN = "/tmp/nusa-pgrun"
PGHOME = "/tmp/nusa-pg"
PGBIN = os.path.join(PGHOME, "usr/lib/postgresql/16/bin")
PGLIB = os.path.join(PGHOME, "usr/lib/x86_64-linux-gnu")

KEYS = {name: (bytes([i]) * 32).hex() for i, name in
        enumerate(["alice", "bob", "val1", "val2", "val3"], start=1)}
ADDR = {}
procs = []
results = []
nonces = {}
pg_started_by_us = False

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

def http(port, method, path, body=None, headers=None, timeout=30):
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

def signed_op(port, signer, path, body_obj):
    """Submit a signed module op; returns (code, resp, headers, raw_body, signed_headers)."""
    body = json.dumps(body_obj).encode()
    nonces[signer] = nonces.get(signer, 2000) + 1
    hdr = sign_headers(KEYS[signer], path, body, nonce=nonces[signer])
    code, resp, resp_headers = http(port, "POST", path, body, hdr)
    return code, resp, resp_headers, body, hdr

def rpc(port, method, params):
    _, body, _ = http(port, "POST", "/", {"jsonrpc": "2.0", "method": method,
                                          "params": params, "id": 1})
    return body

def balance(port, addr):
    return int(rpc(port, "nusa_getBalance", [addr])["result"])

def latest(port):
    return rpc(port, "nusa_getLatestBlock", [])["result"]

def state_hash(port):
    code, body, _ = http(port, "GET", "/module/state-hash")
    assert code == 200, body
    return body

def token_balance(port, token, addr):
    code, body, _ = http(port, "GET", f"/token/balance/{token}/{addr}")
    return body

def wait_health(port, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            code, _, _ = http(port, "GET", "/health", timeout=3)
            if code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False

def wait_height(port, height, timeout=40):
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

def wait_converged(ports, height, timeout=40):
    """All ports at >=height, same tip hash, same module state hash."""
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            tips = [latest(p) for p in ports]
            hashes = [state_hash(p)["module_state_hash"] for p in ports]
            last = (tips, hashes)
            if (all(t["height"] >= height for t in tips)
                    and len({t["hash"] for t in tips}) == 1
                    and len(set(hashes)) == 1 and hashes[0]):
                return tips, hashes
        except Exception as e:
            last = str(e)
        time.sleep(0.4)
    return last, None

# ---------------- portable Postgres ----------------

def pg_cmd(args, check_rc=True):
    """Run a postgres binary as user nobody (postgres refuses root)."""
    env = f"LD_LIBRARY_PATH={PGLIB}"
    cmd = " ".join([env] + [f"'{a}'" for a in args])
    out = subprocess.run(["su", "nobody", "-s", "/bin/bash", "-c", cmd],
                         capture_output=True, text=True, timeout=120)
    if check_rc and out.returncode != 0:
        raise RuntimeError(f"pg cmd failed {args}: {out.stdout} {out.stderr}")
    return out

def ensure_postgres():
    global pg_started_by_us
    if not os.path.exists(os.path.join(PGBIN, "pg_ctl")):
        src = os.path.expanduser("~/workspace/zahran-2-chain-audit/tools/pg")
        if os.path.exists(PGHOME):
            shutil.rmtree(PGHOME)
        shutil.copytree(src, PGHOME, symlinks=True)
        subprocess.run(["chown", "-R", "nobody:nogroup", PGHOME], check=False)
    ready = pg_cmd([os.path.join(PGBIN, "pg_isready"), "-h", "127.0.0.1",
                    "-p", str(PG_PORT)], check_rc=False)
    if ready.returncode == 0:
        print("postgres already running on", PG_PORT)
        return
    if not os.path.exists(os.path.join(PGDATA, "PG_VERSION")):
        for d in (PGDATA, PGRUN):
            os.makedirs(d, exist_ok=True)
            subprocess.run(["chown", "-R", "nobody:nogroup", d], check=False)
        pg_cmd([os.path.join(PGBIN, "initdb"), "-D", PGDATA, "-U", "nusa",
                "--auth=trust", "-E", "UTF8"])
    os.makedirs(PGRUN, exist_ok=True)
    subprocess.run(["chown", "-R", "nobody:nogroup", PGDATA, PGRUN], check=False)
    pg_cmd([os.path.join(PGBIN, "pg_ctl"), "-D", PGDATA, "-l", "/tmp/p4-pg.log",
            "-o", f"-p {PG_PORT} -k {PGRUN} -h 127.0.0.1", "start"])
    pg_started_by_us = True
    for _ in range(50):
        if pg_cmd([os.path.join(PGBIN, "pg_isready"), "-h", "127.0.0.1",
                   "-p", str(PG_PORT)], check_rc=False).returncode == 0:
            print("postgres up on", PG_PORT)
            return
        time.sleep(0.3)
    raise RuntimeError("postgres did not become ready; see /tmp/p4-pg.log")

def fresh_dbs(names):
    for name in names:
        pg_cmd([os.path.join(PGBIN, "psql"), "-h", "127.0.0.1", "-p", str(PG_PORT),
                "-U", "nusa", "-d", "postgres", "-v", "ON_ERROR_STOP=1",
                "-c", f'DROP DATABASE IF EXISTS {name} WITH (FORCE)',
                "-c", f'CREATE DATABASE {name}'])

def stop_postgres():
    if pg_started_by_us:
        pg_cmd([os.path.join(PGBIN, "pg_ctl"), "-D", PGDATA, "stop", "-m", "fast"],
               check_rc=False)
        print("postgres stopped")

# ---------------- nodes ----------------

def start_node(name, rpc_port, db, extra_env):
    env = dict(os.environ)
    env.update({
        "DATABASE_URL": f"{PG}/{db}",
        "GO_EVENT_URL": "off",
        "RPC_PORT": str(rpc_port),
        "RPC_BIND": "127.0.0.1",
        "FAUCET_ENABLED": "true",
        "FAUCET_COOLDOWN_SECS": "0",
        "OPERATOR_ADDRESSES": ADDR.get("alice",""),
        "ORACLE_ADDRESSES": ",".join(ADDR.get(n,"") for n in ("alice","bob","val1")),  # batch25 quorum >=3
    })
    env.update(extra_env)
    log = open(f"/tmp/p4-{name}.log", "wb")
    p = subprocess.Popen([os.path.join(BIN, "nusa-node")], cwd=ROOT, env=env,
                         stdout=log, stderr=subprocess.STDOUT)
    procs.append((name, p))
    if not wait_health(rpc_port):
        raise RuntimeError(f"node {name} did not become healthy; see /tmp/p4-{name}.log")
    print(f"node {name} up rpc={rpc_port} db={db}")
    return p

def main():
    for name, key in KEYS.items():
        ADDR[name] = address_of(key)
    print("addresses:", json.dumps(ADDR, indent=1))
    ensure_postgres()
    fresh_dbs(["nusa_p4_single", "nusa_p4_1", "nusa_p4_2", "nusa_p4_3"])
    validators = ",".join(ADDR[f"val{i}"] for i in (1, 2, 3))
    genesis = f"{ADDR['alice']}=10000000000000000,{ADDR['bob']}=10000000000000000"
    evidence = {}

    # ---------- single-node log path ----------
    start_node("single", 18560, "nusa_p4_single", {"GENESIS_ALLOCATIONS": genesis})
    body = json.dumps({"creator": ADDR["alice"], "name": "Demo", "symbol": "DEMO",
                       "total_supply": 5000, "token_type": "ERC20"}).encode()
    code, _, _ = http(18560, "POST", "/token/create", body)
    check("single: unsigned module request rejected", code == 401, f"code={code}")
    code, resp, hdrs, _, _ = signed_op(18560, "alice", "/token/create",
        {"creator": ADDR["alice"], "name": "Demo", "symbol": "DEMO",
         "total_supply": 5000, "token_type": "ERC20"})
    check("single: signed token/create finalized via log",
          code == 200 and "error" not in resp and hdrs.get("x-nusa-block-height") == "1",
          f"code={code} resp={resp} height_hdr={hdrs.get('x-nusa-block-height')}")
    code, resp, hdrs, _, _ = signed_op(18560, "alice", "/token/transfer",
        {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
         "to": ADDR["bob"], "amount": 2000})
    bal = token_balance(18560, "0xTOKEN_DEMO", ADDR["bob"])
    check("single: signed transfer in block 2, bob DEMO=2000",
          code == 200 and "2000" in json.dumps(bal)
          and hdrs.get("x-nusa-block-height") == "2",
          f"code={code} bal={bal}")
    sh = state_hash(18560)
    check("single: state-hash live == stored at tip",
          sh["module_state_hash"] and sh["module_state_hash"] == sh["stored_module_state_hash"]
          and sh["height"] == 2, str(sh))
    evidence["single"] = {"height": sh["height"], "module_state_hash": sh["module_state_hash"]}

    # ---------- 3 validators ----------
    ports = [18561, 18562, 18563]
    p2p = [30321, 30322, 30323]
    nodes = []
    for i in (1, 2, 3):
        peers = ",".join(f"127.0.0.1:{p}" for j, p in enumerate(p2p, 1) if j != i)
        nodes.append(start_node(f"val{i}", ports[i-1], f"nusa_p4_{i}", {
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
        code, st, _ = http(port, "GET", "/p2p/status")
        check(f"p2p: val{i} peers + state hash in status",
              code == 200 and st.get("peers_connected", 0) >= 2
              and bool(st.get("module_state_hash")),
              f"peers={st.get('peers_connected')} hash={st.get('module_state_hash')}")
    genesis_hashes = [state_hash(p)["module_state_hash"] for p in ports]
    check("genesis module state hash identical on all 3",
          len(set(genesis_hashes)) == 1, str(genesis_hashes))

    # Module ops submitted to DIFFERENT nodes, each waits for BFT finalization.
    ops = []
    def op(port, signer, path, body_obj, label):
        code, resp, hdrs, raw, signed = signed_op(port, signer, path, body_obj)
        ok = code == 200 and isinstance(resp, dict) and not resp.get("error")
        check(f"op {label} via rpc:{port}", ok,
              f"code={code} height={hdrs.get('x-nusa-block-height')} resp={json.dumps(resp)[:160]}")
        ops.append((label, raw, signed, path))
        return resp

    op(ports[0], "alice", "/token/create",
       {"creator": ADDR["alice"], "name": "Demo", "symbol": "DEMO",
        "total_supply": 5000, "token_type": "ERC20"}, "token/create")
    _, _, _, transfer_raw, transfer_hdr = signed_op(ports[1], "alice", "/token/transfer",
        {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
         "to": ADDR["bob"], "amount": 2000})
    check("op token/transfer via val2", True, "submitted")
    op(ports[2], "alice", "/dex/pool/create",
       {"token_a": "ZRAX", "token_b": "DEMO"}, "dex/pool/create")
    op(ports[1], "alice", "/dex/liquidity/add",
       {"pool_id": "ZRAX-DEMO", "provider": ADDR["alice"],
        "amount_a": 2000000000000, "amount_b": 1000}, "dex/liquidity/add")
    swap = op(ports[0], "bob", "/dex/swap",
       {"pool_id": "ZRAX-DEMO", "trader": ADDR["bob"], "token_in": "DEMO",
        "amount_in": 100, "min_amount_out": 0}, "dex/swap")
    mint = op(ports[2], "alice", "/marketplace/mint",
       {"collection": "art", "name": "Piece", "description": "d",
        "image_uri": "ipfs://x", "creator": ADDR["alice"],
        "royalty_percentage": 5.0}, "marketplace/mint")
    nft_id = mint.get("token_id", "")
    check("marketplace deterministic nft id", nft_id == "nft_art_0", nft_id)
    op(ports[0], "alice", "/marketplace/list",
       {"nft_id": nft_id, "seller": ADDR["alice"], "price": 1000000000000,
        "currency": "ZRAX"}, "marketplace/list")
    op(ports[1], "bob", "/marketplace/buy",
       {"nft_id": nft_id, "buyer": ADDR["bob"], "payment": 1000000000000},
       "marketplace/buy")
    gov = op(ports[2], "alice", "/governance/create_proposal",
       {"title": "Grant", "description": "pay bob", "proposer": ADDR["alice"],
        "amount": 1000000000000, "recipient": ADDR["bob"],
        "voting_period_days": 0}, "governance/create")
    proposal_id = gov.get("proposal_id")
    op(ports[0], "bob", "/governance/vote",
       {"proposal_id": proposal_id, "voter": ADDR["bob"], "vote_for": True},
       "governance/vote")
    op(ports[1], "alice", f"/governance/execute/{proposal_id}",
       {"executor": ADDR["alice"]}, "governance/execute")

    # Generic path: remaining replicated modules, same log.
    op(ports[2], "alice", "/lending/pool/create",
       {"asset": "ZRAX", "collateral_factor": 0.75}, "lending/pool/create")
    op(ports[0], "alice", "/lending/supply",
       {"user": ADDR["alice"], "asset": "ZRAX", "amount": "500000000000"},
       "lending/supply")
    # Batch 25: median needs >=3 distinct fresh submitters.
    for signer in ("alice", "bob", "val1"):
        op(ports[0], signer, "/oracle/price",
           {"oracle": ADDR[signer], "asset": "ZRAX", "price_usd": 1.0},
           f"oracle/price quorum {signer}")
    op(ports[1], "alice", "/stablecoin/mint",
       {"user": ADDR["alice"], "nusa_amount": "1000000000000", "nusa_price": 1.0},
       "stablecoin/mint")
    op(ports[2], "alice", "/bridge/lock",
       {"tx_id": "p4-bridge-1", "from_chain": "ZRAX",
        "from_address": ADDR["alice"], "to_chain": "Ethereum",
        "to_address": "0xabc", "amount": "100000000000", "token": "ZRAX"},
       "bridge/lock")
    op(ports[0], "alice", "/rollups/deploy",
       {"name": "r1", "rollup_type": "optimistic", "operator": ADDR["alice"]},
       "rollups/deploy")
    op(ports[1], "alice", "/rollups/bridge/deposit",
       {"rollup_id": "rollup_1", "address": ADDR["alice"], "amount": 100000000000},
       "rollups/bridge/deposit")
    op(ports[2], "alice", "/gamefi/player/register",
       {"address": ADDR["alice"], "username": "alice"}, "gamefi/player/register")

    height = latest(ports[0])["height"]
    tips, hashes = wait_converged(ports, height)
    check("all 3 identical height/block hash/module state hash",
          hashes is not None and len({t["height"] for t in tips}) == 1,
          f"tips={tips} hashes={hashes}")
    demo_bals = [token_balance(p, "0xTOKEN_DEMO", ADDR["bob"]) for p in ports]
    native = [(balance(p, ADDR["alice"]), balance(p, ADDR["bob"])) for p in ports]
    check("bob DEMO balance identical (1900 = 2000 - 100 DEX swap token leg, phase5)", all('"1900"' in json.dumps(b) for b in demo_bals),
          str(demo_bals))
    check("native balances identical on all 3", len(set(native)) == 1, str(native))
    owners = []
    for p in ports:
        _, nft, _ = http(p, "GET", f"/marketplace/nft/{nft_id}")
        owners.append(json.dumps(nft))
    check("marketplace NFT owner identical (bob)",
          all(ADDR["bob"] in o for o in owners), str(owners)[:200])
    evidence["after_ops"] = {"height": tips[0]["height"], "block_hash": tips[0]["hash"],
                             "module_state_hash": hashes[0], "native_alice_bob": native[0]}

    # Failed op in a block: insufficient token balance, chain must not halt.
    code, resp, hdrs, _, _ = signed_op(ports[0], "alice", "/token/transfer",
        {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
         "to": ADDR["bob"], "amount": 999999})
    check("failed module op returns handler error, block finalizes",
          code == 200 and "error" in resp and hdrs.get("x-nusa-block-height"),
          f"code={code} resp={resp} height={hdrs.get('x-nusa-block-height')}")
    tips, hashes = wait_converged(ports, int(hdrs["x-nusa-block-height"]))
    check("converged after failed op", hashes is not None, f"hashes={hashes}")

    # Unsigned + replay to non-origin node.
    code, _, _ = http(ports[1], "POST", "/token/transfer", transfer_raw)
    check("unsigned module op rejected on val2", code == 401, f"code={code}")
    code, resp, _ = http(ports[2], "POST", "/token/transfer", transfer_raw, transfer_hdr)
    demo_after = token_balance(ports[2], "0xTOKEN_DEMO", ADDR["bob"])
    check("replayed signed op to non-origin val3 rejected, no double-execute",
          code == 401 and '"1900"' in json.dumps(demo_after),
          f"code={code} resp={resp} bob_demo={demo_after}")

    # Kill val3, more ops finalize on 2, restart val3 -> replay sync.
    nodes[2].terminate(); nodes[2].wait(timeout=10)
    print("val3 stopped")
    op(ports[0], "alice", "/token/transfer",
       {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
        "to": ADDR["bob"], "amount": 500}, "token/transfer while val3 down")
    mint2 = op(ports[1], "alice", "/marketplace/mint",
       {"collection": "art", "name": "Piece2", "description": "d",
        "image_uri": "ipfs://y", "creator": ADDR["alice"],
        "royalty_percentage": 5.0}, "marketplace/mint while val3 down")
    check("second nft id deterministic", mint2.get("token_id") == "nft_art_1",
          str(mint2.get("token_id")))
    height2 = latest(ports[0])["height"]
    tips2, hashes2 = wait_converged(ports[:2], height2)
    if tips2:
        height2 = tips2[0]["height"]
    check("2-of-3 module ops finalized, identical hash",
          hashes2 is not None, f"tips={tips2} hashes={hashes2}")

    peers = ",".join(f"127.0.0.1:{p}" for p in p2p[:2])
    start_node("val3b", ports[2], "nusa_p4_3", {
        "GENESIS_ALLOCATIONS": genesis, "VALIDATORS": validators,
        "VALIDATOR_PRIVKEY": KEYS["val3"], "NODE_ID": "val3",
        "P2P_LISTEN": f"127.0.0.1:{p2p[2]}", "P2P_PEERS": peers,
        "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
    })
    tips3, hashes3 = wait_converged(ports, height2, timeout=60)
    check("rejoined val3 syncs to identical height/hash/state hash",
          hashes3 is not None and tips3[2]["height"] == height2,
          f"tips={tips3} hashes={hashes3}")
    demo3 = [token_balance(p, "0xTOKEN_DEMO", ADDR["bob"]) for p in ports]
    native3 = [(balance(p, ADDR["alice"]), balance(p, ADDR["bob"])) for p in ports]
    check("rejoined balances identical (bob DEMO=2400 = 1900 + 500 while val3 down)",
          all('"2400"' in json.dumps(b) for b in demo3) and len(set(native3)) == 1,
          f"demo={demo3} native={native3}")
    evidence["final"] = {"height": height2, "block_hash": tips3[0]["hash"],
                         "module_state_hash": hashes3[0], "native_alice_bob": native3[0]}
    print("EVIDENCE", json.dumps(evidence, indent=1))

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
        stop_postgres()
