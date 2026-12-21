#!/usr/bin/env python3
"""Phase 5 acceptance: verified post-state commitments, roles/oracle/
bridge threshold, non-native legs, persisted receipts, tamper rejection.

Reuses the phase 4 harness (portable Postgres, signed ops). 3 validators,
separate DBs. Exits non-zero on any failure. Local sandbox only.
"""
import hashlib, json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acceptance_phase4 as h

ROOT = h.ROOT
check, http, signed_op = h.check, h.http, h.signed_op
ADDR, KEYS = h.ADDR, h.KEYS

def ed25519_sign(key_hex, msg: bytes):
    """Sign with Node crypto (zero-dep): PKCS8 wrap of raw Ed25519 seed."""
    js = """
const c=require('crypto');
const seed=Buffer.from(process.argv[1],'hex');
const der=Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]);
const key=c.createPrivateKey({key:der,format:'der',type:'pkcs8'});
const pub=c.createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32);
const sig=c.sign(null,Buffer.from(process.argv[2],'utf8'),key);
console.log(JSON.stringify({pubkey:'0x'+pub.toString('hex'),signature:'0x'+sig.toString('hex')}));
"""
    out = subprocess.run(["node", "-e", js, key_hex, msg.decode()],
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError("node sign failed: " + out.stderr)
    return json.loads(out.stdout)

def claim_sigs(action, tx_id, claim_id, recipient, from_address, amount, source_chain, signers):
    # v3 claim (batch 23): length-prefixed, binds from_address
    # (empty for mint). Chain id = MAINNET_CHAIN_ID default.
    def lp(x): return f"{len(x.encode())}:{x}"
    msg = ("nusa-bridge-claim:v3\n1313376900\n" + "\n".join(
        [lp(action), lp(tx_id), lp(claim_id), lp(recipient), lp(from_address),
         str(amount), lp(source_chain)]) + "\n").encode()
    sigs = []
    for name in signers:
        s = ed25519_sign(KEYS[name], msg)
        sigs.append({"signer": ADDR[name], "pubkey": s["pubkey"],
                     "signature": s["signature"]})
    return sigs

def main():
    for name, key in KEYS.items():
        ADDR[name] = h.address_of(key)
    print("addresses:", json.dumps(ADDR))
    h.ensure_postgres()
    h.fresh_dbs(["nusa_p5_1", "nusa_p5_2", "nusa_p5_3"])
    validators = ",".join(ADDR[f"val{i}"] for i in (1, 2, 3))
    genesis = f"{ADDR['alice']}=10000000000000000,{ADDR['bob']}=10000000000000000"
    ports, p2p = [18571, 18572, 18573], [30331, 30332, 30333]
    base_env = {
        "GENESIS_ALLOCATIONS": genesis, "VALIDATORS": validators,
        "OPERATOR_ADDRESSES": f"{ADDR['alice']},{ADDR['bob']}",
        "ORACLE_ADDRESSES": f"{ADDR['alice']},{ADDR['bob']},{ADDR['val1']}",
        "BRIDGE_THRESHOLD": "2", "EPOCH_BLOCKS": "1000",
        "CONSENSUS_ROUND_TIMEOUT_MS": "3000",
    }
    nodes = []
    def start(i, extra=None, name=None):
        env = dict(base_env)
        env.update({"VALIDATOR_PRIVKEY": KEYS[f"val{i}"], "NODE_ID": f"val{i}",
                    "P2P_LISTEN": f"127.0.0.1:{p2p[i-1]}",
                    "P2P_PEERS": ",".join(f"127.0.0.1:{p}" for j, p in enumerate(p2p, 1) if j != i)})
        if extra: env.update(extra)
        return h.start_node(name or f"p5val{i}", ports[i-1], f"nusa_p5_{i}", env)
    for i in (1, 2, 3):
        nodes.append(start(i))
    time.sleep(3)

    def op(port, signer, path, body, label, expect_ok=True):
        code, resp, hdrs, raw, signed = signed_op(port, signer, path, body)
        ok = code == 200 and isinstance(resp, dict) and not resp.get("error")
        check(f"op {label} via rpc:{port}", ok == expect_ok,
              f"code={code} height={hdrs.get('x-nusa-block-height')} resp={json.dumps(resp)[:200]}")
        return code, resp, hdrs

    # Batch 25: oracle median needs >=3 distinct fresh submitters.
    op(ports[0], "alice", "/oracle/price",
       {"oracle": ADDR["alice"], "asset": "NUSA", "price_usd": 1.20}, "oracle alice 1.20")
    op(ports[1], "bob", "/oracle/price",
       {"oracle": ADDR["bob"], "asset": "NUSA", "price_usd": 1.30}, "oracle bob 1.30")
    op(ports[2], "val1", "/oracle/price",
       {"oracle": ADDR["val1"], "asset": "NUSA", "price_usd": 1.25}, "oracle val1 1.25 (quorum)")
    # Phase 7: wait for val3 to apply bob's op before reading its
    # oracle view (apply-lag race exposed by faster finalization).
    h.wait_converged(ports, h.latest(ports[2])["height"], timeout=60)
    code, view, _ = http(ports[2], "GET", "/oracle/price")
    check("oracle median 1.25 visible on val3",
          code == 200 and abs((view.get("price_usd") or 0) - 1.25) < 1e-9
          and not view.get("stale"), str(view)[:220])

    # Non-operator admin action -> 403 at admission.
    code, resp, _ = signed_op(ports[0], "val1", "/gamefi/rewards/fund",
        {"operator": ADDR["val1"], "funder": ADDR["val1"], "amount": 1000})[:3]
    check("non-operator rewards/fund rejected 403", code == 403,
          f"code={code} resp={resp}")

    # Token + non-native DEX leg.
    op(ports[0], "alice", "/token/create",
       {"creator": ADDR["alice"], "name": "Demo", "symbol": "DEMO",
        "total_supply": 5000, "token_type": "ERC20"}, "token/create")
    op(ports[1], "alice", "/token/transfer",
       {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
        "to": ADDR["bob"], "amount": 2000}, "token/transfer")
    op(ports[2], "alice", "/dex/pool/create",
       {"token_a": "NUSA", "token_b": "DEMO"}, "dex/pool/create")
    op(ports[1], "alice", "/dex/liquidity/add",
       {"pool_id": "NUSA-DEMO", "provider": ADDR["alice"],
        "amount_a": 2000000000000, "amount_b": 1000}, "dex/add (token leg debited)")
    h.wait_converged(ports, h.latest(ports[1])["height"], timeout=60)
    alice_demo = h.token_balance(ports[0], "0xTOKEN_DEMO", ADDR["alice"])
    check("alice DEMO 3000-1000=2000 after add", '"2000"' in json.dumps(alice_demo),
          str(alice_demo))
    op(ports[0], "bob", "/dex/swap",
       {"pool_id": "NUSA-DEMO", "trader": ADDR["bob"], "token_in": "DEMO",
        "amount_in": 100, "min_amount_out": 0}, "dex/swap DEMO->NUSA")
    h.wait_converged(ports, h.latest(ports[0])["height"], timeout=60)
    bob_demo = h.token_balance(ports[2], "0xTOKEN_DEMO", ADDR["bob"])
    check("bob DEMO 2000-100=1900 on val3", '"1900"' in json.dumps(bob_demo),
          str(bob_demo))

    # Oracle-priced lending + stablecoin.
    op(ports[2], "alice", "/lending/pool/create",
       {"asset": "NUSA", "collateral_factor": 0.75}, "lending/pool/create")
    op(ports[0], "alice", "/lending/supply",
       {"user": ADDR["alice"], "asset": "NUSA", "amount": "2000000000000"},
       "lending/supply")
    op(ports[1], "bob", "/lending/collateral/deposit",
       {"user": ADDR["bob"], "asset": "NUSA", "amount": "2000000000000"},
       "lending/collateral")
    _, borrow, _ = op(ports[2], "bob", "/lending/borrow",
       {"user": ADDR["bob"], "asset": "NUSA", "amount": "500000000000"},
       "lending/borrow (oracle-priced)")
    _, mint, _ = op(ports[1], "alice", "/stablecoin/mint",
       {"user": ADDR["alice"], "nusa_amount": "1000000000000", "nusa_price": 999.0},
       "stablecoin/mint (caller price ignored)")
    check("stablecoin used oracle median, not caller 999",
          mint.get("price_source") == "oracle:median"
          and abs(float(mint.get("price_used") or 0) - 1.25) < 1e-9,
          json.dumps(mint)[:220])

    # Bridge: lock, single-sig mint rejected, threshold mint succeeds, replay rejected.
    op(ports[2], "alice", "/bridge/lock",
       {"tx_id": "p5-bridge-1", "from_chain": "NUSA", "from_address": ADDR["alice"],
        "to_chain": "Ethereum", "to_address": ADDR["bob"],
        "amount": "100000000000", "token": "NUSA"}, "bridge/lock")
    bob_before = h.balance(ports[0], ADDR["bob"])
    one = claim_sigs("mint", "p5-bridge-1", "p5-claim-1", ADDR["bob"], "", "100000000000", "NUSA", ["alice"])
    code, resp, _ = signed_op(ports[0], "alice", "/bridge/mint",
        {"tx_id": "p5-bridge-1", "to_chain": "Ethereum", "to_address": ADDR["bob"],
         "amount": "100000000000", "operator": ADDR["alice"],
         "claim_id": "p5-claim-1", "source_chain": "NUSA",
         "signatures": one})[:3]
    check("bridge mint single-signature rejected (threshold 2)",
          isinstance(resp, dict) and bool(resp.get("error")),
          f"code={code} resp={json.dumps(resp)[:200]}")
    two = claim_sigs("mint", "p5-bridge-1", "p5-claim-1", ADDR["bob"], "", "100000000000", "NUSA",
                     ["alice", "bob"])
    op(ports[1], "alice", "/bridge/mint",
       {"tx_id": "p5-bridge-1", "to_chain": "Ethereum", "to_address": ADDR["bob"],
        "amount": "100000000000", "operator": ADDR["alice"],
        "claim_id": "p5-claim-1", "source_chain": "NUSA", "signatures": two},
       "bridge/mint 2-of-2 threshold")
    # Mint creates wrapped bookkeeping; burn/unlock releases native.
    unlock_sigs = claim_sigs("unlock", "p5-bridge-1", "p5-claim-unlock-1", ADDR["bob"], ADDR["bob"],
                             "100000000000", "Ethereum", ["alice", "bob"])
    op(ports[2], "alice", "/bridge/burn",
       {"tx_id": "p5-bridge-1", "from_address": ADDR["bob"],
        "to_address": ADDR["bob"], "amount": "100000000000",
        "wrapped_token_id": "wEthereum-p5-bridge-1",
        "operator": ADDR["alice"], "claim_id": "p5-claim-unlock-1",
        "source_chain": "Ethereum", "signatures": unlock_sigs},
       "bridge/burn unlock 2-of-2 threshold")
    h.wait_converged(ports, h.latest(ports[2])["height"], timeout=60)
    bob_after = h.balance(ports[2], ADDR["bob"])
    check("bridge unlock credited bob exactly locked amount",
          bob_after - bob_before == 100000000000,
          f"before={bob_before} after={bob_after}")

    # Validator stake op (replicated, core-executed).
    op(ports[0], "bob", "/validator/stake",
       {"validator": ADDR["bob"], "amount": 2000000000000}, "validator/stake bob 2 NUSA")

    # Legacy privacy stub removed (batch 6): route is gone (404),
    # not a 501 stub. zkVM fake proof rejected (real prove/verify
    # in shell step).
    code, resp, _ = http(ports[0], "POST", "/privacy/tx/create", {"x": 1})
    check("legacy privacy endpoint removed (404)", code == 404,
          f"code={code} resp={resp}")
    code, resp, _ = http(ports[0], "POST", "/zkvm/verify",
        {"program": [{"op": "SQUARE", "operand": 0}], "program_id": "00",
         "initial_acc": None, "public_inputs": [11, 13, 17, 19],
         "output": 1, "proof_hex": "010203"})
    check("zkvm fake proof rejected",
          isinstance(resp, dict) and resp.get("valid") is not True,
          f"code={code} resp={json.dumps(resp)[:200]}")

    height = h.latest(ports[0])["height"]
    tips, hashes = h.wait_converged(ports, height, timeout=60)
    check("all 3 identical height/block hash/module state hash",
          hashes is not None and len({t["height"] for t in tips}) == 1,
          f"tips={tips} hashes={hashes}")
    native = [(h.balance(p, ADDR["alice"]), h.balance(p, ADDR["bob"])) for p in ports]
    check("native balances identical on all 3", len(set(native)) == 1, str(native))

    # Explorer history endpoints match node data.
    code, blk, _ = http(ports[0], "GET", f"/explorer/block/{height}")
    check("explorer block has module_ops list",
          code == 200 and isinstance(blk.get("module_ops"), list)
          and blk.get("hash") == tips[0]["hash"], json.dumps(blk)[:220])
    code, hist, _ = http(ports[1], "GET", f"/explorer/address/{ADDR['alice']}/history")
    check("explorer address history non-empty for alice",
          code == 200 and len(hist.get("history") or []) > 0,
          json.dumps(hist)[:220])
    code, resp, _ = http(ports[0], "GET", "/explorer/block/999999")
    check("explorer unknown block 404 JSON error",
          code == 404 and isinstance(resp, dict) and "error" in resp,
          f"code={code} resp={resp}")

    # Receipt persisted + queryable; kill val3, op finalizes 2-of-3,
    # restart val3 -> sync + receipt still queryable there.
    _, _, hdrs = op(ports[0], "alice", "/token/transfer",
       {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
        "to": ADDR["bob"], "amount": 100}, "token/transfer receipt probe")
    op_id = hdrs.get("x-nusa-module-op-id")
    nodes[2].terminate(); nodes[2].wait(timeout=10)
    print("val3 stopped")
    op(ports[1], "alice", "/token/transfer",
       {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
        "to": ADDR["bob"], "amount": 100}, "token/transfer while val3 down")
    height2 = h.latest(ports[0])["height"]
    tips2, hashes2 = h.wait_converged(ports[:2], height2, timeout=60)
    check("2-of-3 finalized while val3 down", hashes2 is not None,
          f"tips={tips2}")
    if tips2: height2 = tips2[0]["height"]
    nodes[2] = start(3, name="p5val3b")
    tips3, hashes3 = h.wait_converged(ports, height2, timeout=90)
    check("rejoined val3 identical height/hash/state hash",
          hashes3 is not None and tips3[2]["height"] == height2,
          f"tips={tips3} hashes={hashes3}")
    if op_id:
        code, receipt, _ = http(ports[2], "GET", f"/module/op/{op_id}")
        check("receipt queryable on rejoined val3 after restart",
              code == 200 and json.dumps(receipt).find("success") >= 0,
              f"code={code} receipt={json.dumps(receipt)[:220]}")

    # Tampered post-state hash proposer rejected, chain continues.
    nodes[0].terminate(); nodes[0].wait(timeout=10)
    nodes[0] = start(1, {"NUSA_TAMPER_POST_STATE_HASH": "1"}, name="p5val1tamper")
    time.sleep(2)
    h_before = h.latest(ports[1])["height"]
    for k in range(4):
        op(ports[1], "alice", "/token/transfer",
           {"token_address": "0xTOKEN_DEMO", "from": ADDR["alice"],
            "to": ADDR["bob"], "amount": 10}, f"op during tamper window {k}")
    tips4, hashes4 = h.wait_converged(ports, h.latest(ports[1])["height"], timeout=90)
    check("chain continued + converged despite tampering proposer",
          hashes4 is not None and tips4[0]["height"] > h_before,
          f"before={h_before} tips={tips4}")
    tamper_log = ""
    for name in ("p5val2", "p5val3b"):
        try: tamper_log += open(f"/tmp/p4-{name}.log").read()
        except OSError: pass
    check("validators logged post-state hash mismatch rejection",
          "post" in tamper_log.lower() and ("mismatch" in tamper_log.lower()
          or "reject" in tamper_log.lower()),
          "log scan p5val2/p5val3b")
    nodes[0].terminate(); nodes[0].wait(timeout=10)
    nodes[0] = start(1, name="p5val1clean")
    tips5, hashes5 = h.wait_converged(ports, h.latest(ports[1])["height"], timeout=90)
    check("clean val1 rejoins identical", hashes5 is not None, f"tips={tips5}")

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
