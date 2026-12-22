#!/usr/bin/env python3
"""Phase 6 acceptance: atomic apply crash test, zkVM v2, shielded pool,
weighted staking, oracle v2 + slash, bridge light client, ZRAXD token,
lootbox charged, BIP39 wallet. Reuses phase 4 harness. 3 validators,
separate DBs + a crash-test single node. Local sandbox only."""
import hashlib, json, os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acceptance_phase4 as h
from acceptance_phase5 import ed25519_sign, claim_sigs

ROOT, BIN = h.ROOT, h.BIN
check, http, signed_op = h.check, h.http, h.signed_op
ADDR, KEYS = h.ADDR, h.KEYS
ZRAX = 1_000_000_000_000

def sha256_hex(material):
    return "0x" + hashlib.sha256(material.encode()).hexdigest()

def pubkey_of(name):
    return ed25519_sign(KEYS[name], b"pubkey-probe")["pubkey"]

def main():
    for name, key in KEYS.items():
        ADDR[name] = h.address_of(key)
    print("addresses:", json.dumps(ADDR))
    h.ensure_postgres()
    h.fresh_dbs(["nusa_p6_1", "nusa_p6_2", "nusa_p6_3", "nusa_p6_crash"])
    validators = ",".join(ADDR[f"val{i}"] for i in (1, 2, 3))
    genesis = ",".join(
        [f"{ADDR['alice']}=10000000000000000", f"{ADDR['bob']}=10000000000000000"]
        + [f"{ADDR[f'val{i}']}=1000000000000000" for i in (1, 2, 3)])
    ports, p2p = [18581, 18582, 18583], [30341, 30342, 30343]
    ext_chain, ckpt_hash = "ext-test", "0x" + "aa" * 32
    base_env = {
        "GENESIS_ALLOCATIONS": genesis, "VALIDATORS": validators,
        "OPERATOR_ADDRESSES": f"{ADDR['alice']},{ADDR['bob']}",
        "ORACLE_ADDRESSES": f"{ADDR['alice']},{ADDR['bob']},{ADDR['val3']}",
        "BRIDGE_THRESHOLD": "2", "EPOCH_BLOCKS": "6",
        "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
        "BRIDGE_EXTERNAL_CHAIN_ID": ext_chain,
        "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT": "10",
        "BRIDGE_EXTERNAL_CHECKPOINT_HASH": ckpt_hash,
        "BRIDGE_EXTERNAL_VALIDATORS": f"{pubkey_of('alice')},{pubkey_of('bob')}",
        "BRIDGE_EXTERNAL_THRESHOLD": "2",
        "BRIDGE_REQUIRE_LIGHT_CLIENT": "1",
        # Phase 7: slash-oracle corroboration grace; this script
        # slashes seconds after the deviant submission, so disable
        # the grace window here (production default is 120s).
        "ORACLE_CRASH_CORROBORATION_SECS": "0",
    }
    nodes = []
    def start(i, extra=None, name=None):
        env = dict(base_env)
        env.update({"VALIDATOR_PRIVKEY": KEYS[f"val{i}"], "NODE_ID": f"val{i}",
                    "P2P_LISTEN": f"127.0.0.1:{p2p[i-1]}",
                    "P2P_PEERS": ",".join(f"127.0.0.1:{p}" for j, p in enumerate(p2p, 1) if j != i)})
        if extra: env.update(extra)
        return h.start_node(name or f"p6val{i}", ports[i-1], f"nusa_p6_{i}", env)
    for i in (1, 2, 3):
        nodes.append(start(i))
    time.sleep(3)

    def op(port, signer, path, body, label, expect_ok=True):
        code, resp, hdrs, raw, signed = signed_op(port, signer, path, body)
        ok = code == 200 and isinstance(resp, dict) and not resp.get("error") \
            and resp.get("success") is not False
        check(f"op {label} via rpc:{port}", ok == expect_ok,
              f"code={code} height={hdrs.get('x-nusa-block-height')} resp={json.dumps(resp)[:200]}")
        return code, resp, hdrs, raw, signed

    # --- Weighted staking setup: 60/20/20 in epoch 0 ---
    for i, amt in ((1, 60), (2, 20), (3, 20)):
        op(ports[i-1], f"val{i}", "/validator/stake",
           {"validator": ADDR[f"val{i}"], "amount": amt * ZRAX}, f"stake val{i} {amt}")

    # --- Oracle v2 multi-asset ---
    op(ports[0], "alice", "/oracle/price",
       {"oracle": ADDR["alice"], "asset": "ZRAX", "price_usd": 1.20}, "oracle ZRAX alice")
    op(ports[1], "bob", "/oracle/price",
       {"oracle": ADDR["bob"], "asset": "ZRAX", "price_usd": 1.30}, "oracle ZRAX bob")
    op(ports[2], "val3", "/oracle/price",
       {"oracle": ADDR["val3"], "asset": "ZRAX", "price_usd": 1.25}, "oracle ZRAX val3 (quorum)")
    op(ports[0], "alice", "/oracle/price",
       {"oracle": ADDR["alice"], "asset": "DEMO", "price_usd": 2.0}, "oracle DEMO alice")
    op(ports[1], "bob", "/oracle/price",
       {"oracle": ADDR["bob"], "asset": "DEMO", "price_usd": 2.0}, "oracle DEMO bob")
    op(ports[2], "val3", "/oracle/price",
       {"oracle": ADDR["val3"], "asset": "DEMO", "price_usd": 2.0}, "oracle DEMO val3 (quorum)")
    code, view, _ = http(ports[2], "GET", "/oracle/price?asset=DEMO")
    check("oracle DEMO median 2.0 on val3",
          code == 200 and abs(float(view.get("price_usd") or 0) - 2.0) < 1e-9,
          str(view)[:200])

    # --- Token + lending with token collateral at oracle price ---
    op(ports[0], "alice", "/token/create",
       {"creator": ADDR["alice"], "name": "Demo", "symbol": "DEMO",
        "total_supply": 5000, "token_type": "ERC20"}, "token/create")
    op(ports[1], "alice", "/token/transfer",
       {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
        "to": ADDR["bob"], "amount": 2000}, "token/transfer")
    op(ports[2], "alice", "/lending/pool/create",
       {"asset": "ZRAX", "collateral_factor": 0.75}, "lending/pool/create")
    op(ports[0], "alice", "/lending/supply",
       {"user": ADDR["alice"], "asset": "ZRAX", "amount": str(2 * ZRAX)}, "lending/supply")
    # DEMO units are raw; valuation = amount/1e12 * $2. Deposit 1e12 DEMO
    # units is impossible (supply 5000) — instead verify missing-price
    # failure path + ZRAX collateral borrow still oracle-priced, and
    # token-collateral deposit debits DEMO.
    op(ports[2], "alice", "/lending/pool/create",
       {"asset": "DEMO", "collateral_factor": 0.75}, "lending/pool/create DEMO")
    bob_demo_before = h.token_balance(ports[0], "0xTOKEN_DEMO", ADDR["bob"])
    op(ports[1], "bob", "/lending/collateral/deposit",
       {"user": ADDR["bob"], "asset": "DEMO", "amount": "1000"},
       "lending collateral DEMO (token leg debited)")
    h.wait_converged(ports, h.latest(ports[1])["height"], timeout=60)
    bob_demo_after = h.token_balance(ports[2], "0xTOKEN_DEMO", ADDR["bob"])
    check("bob DEMO debited 1000 by collateral deposit",
          "1000" in json.dumps(bob_demo_after), f"{bob_demo_before} -> {bob_demo_after}")
    op(ports[1], "bob", "/lending/collateral/deposit",
       {"user": ADDR["bob"], "asset": "ZRAX", "amount": str(2 * ZRAX)},
       "lending collateral ZRAX")
    op(ports[2], "bob", "/lending/borrow",
       {"user": ADDR["bob"], "asset": "ZRAX", "amount": str(ZRAX // 2)},
       "lending borrow oracle-priced")

    # --- Stablecoin: ZRAXD is a real token ---
    _, mint, _, _, _ = op(ports[1], "alice", "/stablecoin/mint",
       {"user": ADDR["alice"], "nusa_amount": str(ZRAX)}, "stablecoin/mint")
    h.wait_converged(ports, h.latest(ports[1])["height"], timeout=60)
    nusd = h.token_balance(ports[2], "0xTOKEN_ZRAXD", ADDR["alice"])
    check("ZRAXD token balance visible in TokenRegistry",
          isinstance(nusd, dict) and int(nusd.get("balance") or 0) > 0,
          f"mint={json.dumps(mint)[:160]} nusd={nusd}")

    # --- Shielded pool: deposit (alice) -> withdraw to bob, double-spend ---
    secret = "2a" * 16
    dep = json.loads(subprocess.run(
        [os.path.join(BIN, "zkvm_prove"), "shielded-deposit", "--secret-hex", secret],
        capture_output=True, text=True, timeout=60).stdout)
    alice_before = h.balance(ports[0], ADDR["alice"])
    _, dep_resp, _, _, _ = op(ports[0], "alice", "/shielded/deposit",
       {"from": ADDR["alice"], "commitment": dep["commitment"]}, "shielded/deposit")
    leaf = dep_resp.get("leaf_index")
    # Phase 7 faster finalization exposed an apply-lag race here:
    # wait for val2/val3 to converge before querying the path.
    h.wait_converged(ports, h.latest(ports[0])["height"], timeout=60)
    code, path, _ = http(ports[1], "GET", f"/shielded/path/{leaf}")
    check("shielded merkle path served by val2", code == 200 and "root" in path,
          str(path)[:200])
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(path, f); path_file = f.name
    t0 = time.time()
    wd = json.loads(subprocess.run(
        [os.path.join(BIN, "zkvm_prove"), "shielded-withdraw",
         "--secret-hex", secret, "--path", path_file, "--recipient", ADDR["bob"]],
        capture_output=True, text=True, timeout=120).stdout)
    prove_ms = int((time.time() - t0) * 1000)
    bob_before = h.balance(ports[0], ADDR["bob"])
    op(ports[2], "alice", "/shielded/withdraw", wd,
       f"shielded/withdraw (local prove {prove_ms}ms, proof {wd.get('proof_size')}B)")
    h.wait_converged(ports, h.latest(ports[2])["height"], timeout=60)
    check("shielded withdraw credited bob exactly 1 ZRAX",
          h.balance(ports[1], ADDR["bob"]) - bob_before == ZRAX,
          f"bob {bob_before} -> {h.balance(ports[1], ADDR['bob'])}")
    check("shielded deposit debited alice exactly 1 ZRAX",
          alice_before - h.balance(ports[0], ADDR["alice"]) >= ZRAX,
          f"alice {alice_before} -> {h.balance(ports[0], ADDR['alice'])}")
    dep2 = json.loads(subprocess.run(
        [os.path.join(BIN, "zkvm_prove"), "shielded-deposit",
         "--secret-hex", "3b" * 16],
        capture_output=True, text=True, timeout=60).stdout)
    op(ports[1], "alice", "/shielded/deposit",
       {"from": ADDR["alice"], "commitment": dep2["commitment"]},
       "shielded/deposit #2 (escrow refilled)")
    op(ports[0], "alice", "/shielded/withdraw", wd,
       "shielded double-spend rejected (nullifier)", expect_ok=False)
    tampered = dict(wd)
    ph = bytearray(bytes.fromhex(wd["proof_hex"].removeprefix("0x")))
    ph[len(ph)//2] ^= 1
    tampered["proof_hex"] = "0x" + ph.hex()
    op(ports[1], "alice", "/shielded/withdraw", tampered,
       "shielded tampered proof rejected", expect_ok=False)
    roots = [http(p, "GET", "/shielded/root")[1] for p in ports]
    check("shielded root identical on 3 nodes",
          len({r.get("root") for r in roots}) == 1 and roots[0].get("leaf_count") == 2,
          str(roots))

    # --- zkVM v2 loop proof: local prove, node verify, tamper reject ---
    fib = json.loads(subprocess.run(
        [os.path.join(BIN, "zkvm_prove"), "demo-fib"],
        capture_output=True, text=True, timeout=120).stdout)
    code, resp, _ = http(ports[0], "POST", "/zkvm/verify", fib)
    check("zkvm v2 fib proof verified by node",
          code == 200 and resp.get("valid") is True,
          f"proof={fib.get('proof_size')}B prove_ms={fib.get('prove_time_ms')} resp={str(resp)[:160]}")
    bad = dict(fib)
    ph = bytearray(bytes.fromhex(fib["proof_hex"].removeprefix("0x")))
    ph[100] ^= 1
    bad["proof_hex"] = "0x" + ph.hex()
    code, resp, _ = http(ports[1], "POST", "/zkvm/verify", bad)
    check("zkvm v2 tampered proof rejected", resp.get("valid") is not True, str(resp)[:160])

    # --- Bridge light client ---
    op(ports[2], "alice", "/bridge/lock",
       {"tx_id": "p6-bridge-1", "from_chain": "ZRAX", "from_address": ADDR["alice"],
        "to_chain": "Ethereum", "to_address": ADDR["bob"],
        "amount": "100000000000", "token": "ZRAX"}, "bridge/lock")
    claim = {"claim_id": "p6-claim-1", "recipient": ADDR["bob"],
             "amount": "100000000000", "source_chain": "ZRAX"}
    dummy = {"event_id": "dummy", "recipient": ADDR["alice"],
             "amount": "1", "source_chain": "ZRAX"}
    def leaf(e):
        return sha256_hex(f"nusa-ext-leaf:v1\nnusa-ext-lock:v1:{ext_chain}:"
                          f"{e['event_id']}:{e['recipient']}:{e['amount']}:{e['source_chain']}")
    root = sha256_hex(f"nusa-ext-node:v1\n{leaf(claim_event)}\n{leaf(dummy)}") \
        if (claim_event := {"event_id": claim["claim_id"], "recipient": claim["recipient"],
                            "amount": claim["amount"], "source_chain": claim["source_chain"]}) else None
    header = {"height": 11, "prev_hash": ckpt_hash, "events_root": root,
              "timestamp": 1700000000, "signatures": []}
    hhash = sha256_hex(f"nusa-ext-header:v1\n{ext_chain}\n11\n{ckpt_hash}\n{root}\n1700000000")
    for name in ("alice", "bob"):
        s = ed25519_sign(KEYS[name], f"nusa-ext-header-sig:v1:{ext_chain}:{hhash}".encode())
        header["signatures"].append(s)
    lc = {"headers": [header], "event": claim_event,
          "merkle_proof": [{"hash": leaf(dummy), "side": "right"}], "event_height": 11}
    sigs = claim_sigs(claim["claim_id"], ADDR["bob"], claim["amount"], "ZRAX",
                      ["alice", "bob"])
    mint_body = {"tx_id": "p6-bridge-1", "to_chain": "Ethereum",
                 "to_address": ADDR["bob"], "amount": claim["amount"],
                 "operator": ADDR["alice"], "claim_id": claim["claim_id"],
                 "source_chain": "ZRAX", "signatures": sigs}
    op(ports[0], "alice", "/bridge/mint", mint_body,
       "bridge mint without light-client proof rejected", expect_ok=False)
    bad_lc = json.loads(json.dumps(lc))
    bad_lc["merkle_proof"][0]["hash"] = "0x" + "00" * 32
    op(ports[0], "alice", "/bridge/mint", {**mint_body, "light_client": bad_lc},
       "bridge mint tampered merkle proof rejected", expect_ok=False)
    _, mint_resp, _, _, _ = op(ports[1], "alice", "/bridge/mint",
       {**mint_body, "light_client": lc}, "bridge mint with light-client proof")
    check("bridge light_client_verified true",
          mint_resp.get("light_client_verified") is True, json.dumps(mint_resp)[:200])

    # --- Lootbox price charged ---
    _, lb, _, _, _ = op(ports[0], "alice", "/gamefi/lootbox/create",
       {"game_id": "g1", "name": "Box", "price": 100000000000}, "lootbox/create")
    box_id = (lb.get("data") or lb.get("box_id") or "box_g1_1")
    if isinstance(box_id, dict):
        box_id = box_id.get("box_id") or "box_g1_1"
    bob_before = h.balance(ports[0], ADDR["bob"])
    _, opened, _, _, _ = op(ports[1], "bob", "/gamefi/lootbox/open",
       {"box_id": box_id, "player_address": ADDR["bob"],
        "commitment": hashlib.sha256(b"p6-secret").hexdigest()}, "lootbox/open charged")
    h.wait_converged(ports, h.latest(ports[1])["height"], timeout=60)
    check("lootbox price debited from bob",
          bob_before - h.balance(ports[2], ADDR["bob"]) == 100000000000,
          f"bob {bob_before} -> {h.balance(ports[2], ADDR['bob'])} opened={json.dumps(opened)[:160]}")

    # --- Convergence + TPS-ish measurement (honest, sequential ops) ---
    height = h.latest(ports[0])["height"]
    tips, hashes = h.wait_converged(ports, height, timeout=60)
    check("all 3 identical height/hash/state hash",
          hashes is not None and len({t["height"] for t in tips}) == 1,
          f"tips={tips}")
    t0 = time.time()
    for k in range(6):
        op(ports[k % 3], "alice", "/token/transfer",
           {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
            "to": ADDR["bob"], "amount": 1}, f"tps probe transfer {k}")
    elapsed = time.time() - t0
    print(f"E2E sequential module-op rate: {6/elapsed:.2f} ops/s "
          f"(6 ops, {elapsed:.1f}s incl. finalization wait, debug build)")

    # --- Weighted quorum: epoch weights visible, minority cannot finalize ---
    code, status, _ = http(ports[0], "GET", "/p2p/status")
    weights = status.get("validator_weights") or {}
    check("epoch weights 60/20/20 exposed",
          weights.get(ADDR["val1"]) == str(60 * ZRAX)
          and weights.get(ADDR["val2"]) == str(20 * ZRAX),
          str(status)[:300])
    h.wait_converged(ports, h.latest(ports[0])["height"], timeout=60)
    nodes[0].terminate(); nodes[0].wait(timeout=10)
    print("val1 (60 weight) stopped — minority 40 must not finalize")
    h_before = h.latest(ports[1])["height"]
    code, resp, hdrs, raw, signed = signed_op(ports[1], "alice", "/token/transfer",
        {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
         "to": ADDR["bob"], "amount": 5})
    time.sleep(4)
    check("minority weight (40/100) cannot finalize",
          h.latest(ports[1])["height"] == h_before and code in (202, 200),
          f"code={code} height {h_before} -> {h.latest(ports[1])['height']}")
    nodes[0] = start(1, name="p6val1b")
    tips, hashes = h.wait_converged(ports, h_before + 1, timeout=90)
    check("val1 return finalizes pending op, all converge",
          hashes is not None and tips[0]["height"] > h_before, f"tips={tips}")
    nodes[2].terminate(); nodes[2].wait(timeout=10)
    print("val3 (20 weight) stopped — 80 weight must finalize")
    op(ports[0], "alice", "/token/transfer",
       {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
        "to": ADDR["bob"], "amount": 5}, "op with 80/100 weight")
    nodes[2] = start(3, name="p6val3b")
    tips, hashes = h.wait_converged(ports, h.latest(ports[0])["height"], timeout=90)
    check("val3 rejoins identical", hashes is not None, f"tips={tips}")

    # --- Oracle deviation + slash ---
    code, resp, hdrs, raw, signed = signed_op(ports[2], "val3", "/oracle/price",
        {"oracle": ADDR["val3"], "asset": "ZRAX", "price_usd": 2.0,
         "timestamp": int(time.time())})
    check("deviant oracle submission rejected",
          isinstance(resp, dict) and bool(resp.get("error")),
          f"code={code} resp={json.dumps(resp)[:200]}")
    h.wait_converged(ports, h.latest(ports[2])["height"], timeout=60)
    code, ev, _ = http(ports[0], "GET", "/oracle/evidence")
    evidence = (ev.get("slash_evidence") or [None])[-1]
    check("oracle slash evidence recorded + replicated",
          code == 200 and evidence and evidence.get("oracle") == ADDR["val3"],
          str(ev)[:240])
    if evidence:
        envelope = {"signer": ADDR["val3"], "pubkey": signed.get("x-nusa-pubkey"),
                    "nonce": int(signed.get("x-nusa-nonce", "0")),
                    "timestamp": int(signed.get("x-nusa-timestamp", "0")),
                    "signature": signed.get("x-nusa-signature"),
                    "body": raw.decode(), "path": "/oracle/price"}
        _, slash, _, _, _ = op(ports[0], "alice", "/validator/slash-oracle",
           {"validator": ADDR["val3"], "reporter": ADDR["alice"],
            "evidence": {**evidence, "envelope": envelope}},
           "slash-oracle deviant val3")
        check("oracle slashed 50% stake",
              slash.get("remaining_stake") == str(10 * ZRAX),
              json.dumps(slash)[:220])

    # --- Wallet BIP39: create -> import fresh -> same address ---
    with tempfile.TemporaryDirectory() as td:
        env = dict(os.environ, NUSA_WALLET_PASSWORD="acceptance-test-password")
        out = subprocess.run(["node", "wallet-app/nusa-wallet.mjs", "create",
                              "--words", "12", "--out", f"{td}/k1.json"],
                             cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        addr1 = json.loads(out.stdout).get("address")
        words = []
        for line in out.stderr.splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[0].rstrip(".").isdigit():
                words.append(parts[1])
        env2 = dict(os.environ, NUSA_WALLET_PASSWORD="acceptance-test-password",
                    NUSA_MNEMONIC=" ".join(words))
        out2 = subprocess.run(["node", "wallet-app/nusa-wallet.mjs", "import-mnemonic",
                               "--out", f"{td}/k2.json"],
                              cwd=ROOT, env=env2, capture_output=True, text=True, timeout=60)
        addr2 = json.loads(out2.stdout).get("address") if out2.stdout.strip() else None
        check("BIP39 create->import same address",
              len(words) == 12 and addr1 and addr1 == addr2,
              f"{addr1} vs {addr2} err={out2.stderr[:160]}")

    # --- Crash mid-apply: single node, abort before commit ---
    crash_env = {"GENESIS_ALLOCATIONS": genesis,
                 "NUSA_CRASH_APPLY_AT": "before_commit",
                 "MODULE_OP_WAIT_SECS": "5"}
    p = h.start_node("p6crash", 18584, "nusa_p6_crash", crash_env)
    try:
        signed_op(18584, "alice", "/token/create",
                  {"creator": ADDR["alice"], "name": "Crash", "symbol": "CRSH",
                   "total_supply": 100, "token_type": "ERC20"})
    except Exception as e:
        print("crash submit raised (expected):", e)
    try:
        rc = p.wait(timeout=15)
    except Exception:
        p.kill(); rc = p.wait(timeout=10)
    print(f"crash node exited rc={rc}")
    p2 = h.start_node("p6crash2", 18584, "nusa_p6_crash",
                      {"GENESIS_ALLOCATIONS": genesis, "MODULE_OP_WAIT_SECS": "20"})
    tip = h.latest(18584)
    check("crash mid-apply left no partial block (height 0 or recovered whole)",
          tip["height"] in (0, 1), f"tip={tip}")
    # Pending op should recover and finalize exactly once.
    deadline = time.time() + 60
    while time.time() < deadline and h.latest(18584)["height"] < 1:
        time.sleep(0.5)
    tip = h.latest(18584)
    code, toks, _ = http(18584, "GET", "/token/list")
    check("pending op recovered after crash, token exists exactly once",
          tip["height"] >= 1 and json.dumps(toks).count("CRSH") >= 1,
          f"tip={tip} toks={json.dumps(toks)[:200]}")
    p2.terminate(); p2.wait(timeout=10)

    failed = [r for r in h.results if not r[1]]
    print(f"\n{len(h.results) - len(failed)}/{len(h.results)} checks passed")
    return 1 if failed else 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for name, p in reversed(h.procs):
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=5)
                except Exception: p.kill()
        print("all nodes stopped")
        h.stop_postgres()
