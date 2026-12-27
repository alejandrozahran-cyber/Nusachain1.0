#!/usr/bin/env python3
"""Four-validator real RPC/Postgres financial flows, CI scratch only.

Synthetic funds/keys/committee events; no external RPC or wallet. Require
identical finalized receipts and committed state on each validator, including
failure receipts. Never reset or drop a database; only a fresh CI service.
"""
import json
import math
import statistics
import os
import pathlib
import subprocess
import tempfile
import time

import acceptance_phase4 as h
import benchmark_tps as bench

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHAIN = 1313376900
UNIT = 10**12
PORTS = [18680, 18681, 18682, 18683]
PEERS = [30480, 30481, 30482, 30483]
NAMES = [f"nusa_bench_financial_{i}" for i in range(4)]
RUNTIME = bytes.fromhex("60003560005560005460005260aa60206000a160206000f3")
INITCODE = bytes([0x60, len(RUNTIME), 0x60, 12, 0x60, 0, 0x39,
                  0x60, len(RUNTIME), 0x60, 0, 0xf3]) + RUNTIME


def require(ok, label):
    if not ok:
        raise RuntimeError(label)
    print("PASS " + label, flush=True)


# Fixed synthetic audit configuration, never a production policy change.
ORACLE_FIXTURE_QUORUM = 3
ORACLE_FIXTURE_WINDOW = 300


def verify_oracle_fixture(view, expected, sample_start, sample_end):
    """Validate the complete scratch-only ZRAX observation evidence.

    expected is the independently generated map of fixture signer addresses
    to submitted USD prices. This checks API evidence, not external market
    truth or independent operator ownership. No settlement decisions use it.
    """
    def invalid():
        raise RuntimeError("invalid synthetic oracle observation evidence")

    def finite_number(value):
        return (type(value) in (int, float) and
                .01 <= value <= 100 and math.isfinite(value))

    if (type(sample_start) is not int or type(sample_end) is not int or
            not 0 < sample_start <= sample_end <= sample_start + ORACLE_FIXTURE_WINDOW or
            type(expected) is not dict or len(expected) != ORACLE_FIXTURE_QUORUM or
            any(not isinstance(k, str) or not k or not finite_number(v)
                for k, v in expected.items())):
        invalid()
    if (type(view) is not dict or view.get("asset") != "ZRAX" or
            view.get("source") != "oracle:median" or
            view.get("quorum_met") is not True or view.get("stale") is not False or
            type(view.get("min_submitters")) is not int or
            view["min_submitters"] != ORACLE_FIXTURE_QUORUM or
            type(view.get("stale_window_secs")) is not int or
            view["stale_window_secs"] != ORACLE_FIXTURE_WINDOW or
            type(view.get("submissions")) is not int or
            view["submissions"] != ORACLE_FIXTURE_QUORUM or
            not finite_number(view.get("price_usd")) or
            view.get("pending_deviations") != []):
        invalid()

    rows = view.get("observations")
    if type(rows) is not list or len(rows) != ORACLE_FIXTURE_QUORUM:
        invalid()
    observed = []
    for row, signer in zip(rows, sorted(expected)):
        if (type(row) is not dict or
                set(row) != {"oracle", "price_usd", "timestamp", "fresh"} or
                row.get("oracle") != signer or row.get("fresh") is not True or
                not finite_number(row.get("price_usd")) or
                row["price_usd"] != expected[signer] or
                type(row.get("timestamp")) is not int or
                # Every sample is on the same scratch host. Bound the
                # observation by the wall-clock interval covering all reads.
                not sample_end - ORACLE_FIXTURE_WINDOW <= row["timestamp"] <=
                    sample_start + ORACLE_FIXTURE_WINDOW):
            invalid()
        observed.append(row["price_usd"])
    if view["price_usd"] != statistics.median(observed):
        invalid()


def verify_stablecoin_fixture(stats, position, *, user, collateral, debt, balance):
    """Exact base-unit accounting for one fresh, synthetic native position."""
    expected_stats = {"total_supply": debt, "nusd_supply": debt,
                      "nusa_reserves": collateral, "bad_debt": 0}
    expected_position = {"nusa_deposited": collateral, "collateral_amount": collateral,
                         "nusd_minted": debt, "nusd_balance": balance, "bad_debt": 0}
    if (type(stats) is not dict or type(position) is not dict
            or stats.get("nusd_token_address") != "0xTOKEN_ZRAXD"
            or stats.get("paused") is not False
            or position.get("user") != user
            or position.get("collateral_asset") != "ZRAX"
            or any(stats.get(name) != str(value) for name, value in expected_stats.items())
            or any(position.get(name) != str(value) for name, value in expected_position.items())
            or balance != debt):
        raise RuntimeError("invalid exact synthetic stablecoin accounting")


def fixture(*args):
    p = subprocess.run(["node", str(ROOT / "scripts/audit_financial_fixtures.mjs"), *args],
                       text=True, capture_output=True, check=True, timeout=30)
    return json.loads(p.stdout)


def rpc(port, name, params):
    body = h.rpc(port, name, params)
    if not isinstance(body, dict) or body.get("error") or "result" not in body:
        raise RuntimeError(f"{name} RPC failed: {str(body)[:300]}")
    return body["result"]


def converge(min_height, timeout=100):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            tips = [h.latest(p) for p in PORTS]
            roots = [h.state_hash(p) for p in PORTS]
            last = (tips, roots)
            if (all(t["height"] >= min_height for t in tips)
                    and len({(t["height"], t["hash"]) for t in tips}) == 1
                    and all(x.get("height") == t["height"] and x.get("tip_hash") == t["hash"]
                            and x.get("merkle_root_committed") is True
                            and x.get("module_state_hash")
                            and x.get("stored_module_state_hash") == x["module_state_hash"]
                            for t, x in zip(tips, roots))
                    and len({x["module_state_hash"] for x in roots}) == 1):
                return tips[0]["height"]
        except (KeyError, TypeError, ValueError, OSError, RuntimeError):
            pass
        time.sleep(.2)
    raise RuntimeError(f"four validators did not converge at height >= {min_height}: {str(last)[:500]}")


class Flow:
    def __init__(self):
        self.receipts = []
        self.index = 0

    def get(self, path):
        rows = []
        for p in PORTS:
            code, body, _ = bench.http_raw(p, "GET", path)
            if code != 200 or (isinstance(body, dict) and body.get("error")):
                raise RuntimeError(f"GET {path} failed on {p}: {code} {str(body)[:200]}")
            rows.append(body)
        # Keep strict equality, but identify differing fields without logging
        # arbitrary response values (e.g. identity or proof material).
        if any(x != rows[0] for x in rows):
            if all(isinstance(x, dict) for x in rows):
                keys = set().union(*(x.keys() for x in rows))
                differing = sorted(key for key in keys if any(
                    key not in x or key not in rows[0] or x[key] != rows[0][key] for x in rows
                ))
            else:
                differing = ["response"]
            raise RuntimeError(f"GET {path} differs across validators; fields={differing}")
        return rows[0]

    def balance(self, address):
        values = [h.balance(p, address) for p in PORTS]
        if len(set(values)) != 1:
            raise RuntimeError("native balance not converged")
        return values[0]

    def token(self, token, address):
        return int(self.get(f"/token/balance/{token}/{address}")["balance"])

    def signed(self, signer, path, body, ok=True):
        # Each call has its own committed op receipt, not just HTTP success.
        p = PORTS[self.index % len(PORTS)]
        self.index += 1
        raw = json.dumps(body).encode()
        h.nonces[signer] = h.nonces.get(signer, 5000) + 1
        headers = h.sign_headers(h.KEYS[signer], path, raw, h.nonces[signer])
        code, result, hdr = bench.http_raw(p, "POST", path, raw, headers)
        op_id = hdr.get("x-nusa-module-op-id")
        height = hdr.get("x-nusa-block-height")
        if code == 202 and op_id and not height:
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                _, pending, _ = bench.http_raw(p, "GET", f"/module/op/{op_id}")
                if isinstance(pending, dict) and pending.get("op_id") == op_id and pending.get("height"):
                    height, code, result = pending["height"], pending["http_status"], pending["response"]
                    break
                time.sleep(.3)
        if not op_id or not height:
            raise RuntimeError(f"{path} lacks finalized receipt: HTTP {code} {str(result)[:350]}")
        converge(int(height))
        receipt = self.get(f"/module/op/{op_id}")
        matched = (receipt["op_id"] == op_id and int(receipt["height"]) == int(height)
                and receipt["success"] is ok and receipt["response"] == result
                and int(receipt["http_status"]) == code)
        if not matched:
            raise RuntimeError(f"{path} expected success={ok}; HTTP {code} response {str(result)[:350]}, "
                               f"receipt {str(receipt)[:500]}")
        require(matched, f"{path} {'success' if ok else 'failure'} receipt identical on all four")
        self.receipts.append((op_id, receipt))
        return result, (raw, headers, op_id)

    def evm_receipt(self, data, expect_success=True):
        txhash = rpc(PORTS[0], "eth_sendRawTransaction", [data["raw"]])
        require(txhash.lower() == data["hash"].lower(), "EVM exact signed transaction hash")
        deadline = time.monotonic() + 100
        while time.monotonic() < deadline:
            row = rpc(PORTS[0], "eth_getTransactionReceipt", [txhash])
            if row is not None:
                height = int(row["blockNumber"], 16)
                converge(height)
                rows = [rpc(p, "eth_getTransactionReceipt", [txhash]) for p in PORTS]
                require(all(r == row for r in rows) and row["status"] == ("0x1" if expect_success else "0x0")
                        and int(row["gasUsed"], 16) > 0,
                        "EVM persisted receipt/status/gas identical on all four")
                return row
            time.sleep(.3)
        raise RuntimeError("EVM transaction did not finalize")


def main(profile="release", postgres_config=bench.configure_ci_postgres):
    postgres_config()
    h.BIN = str(ROOT / "target" / profile)
    h.ensure_postgres()
    h.fresh_dbs(NAMES)
    h.KEYS["val4"] = (bytes([6]) * 32).hex()
    for who in ("alice", "bob", "val1", "val2", "val3", "val4"):
        h.ADDR[who] = h.address_of(h.KEYS[who])
    f = fixture("fixtures")
    alice, bob = h.ADDR["alice"], h.ADDR["bob"]
    require((alice, bob, h.ADDR["val1"]) == (f["alice"], f["bob"], f["val1"]),
            "Rust and JS scratch signing addresses match")
    vals = [h.ADDR[f"val{i}"] for i in range(1, 5)]
    genesis = ",".join(f"{a}={1000*UNIT}" for a in [alice, bob, f["evmSender"], *vals])
    flow = Flow()
    with tempfile.TemporaryDirectory(prefix="zarax-finance-") as temp:
        def start(i):
            return h.start_node(f"finance-{i}", PORTS[i], NAMES[i], {
                "NUSA_NETWORK": "dev", "NUSA_PRODUCTION": "false", "NUSA_CHAIN_ID": str(CHAIN),
                "NUSA_MIN_BLOCK_TIME_SECS": "12", "FAUCET_ENABLED": "false",
                "NUSA_UPGRADE_STATE_FILE": os.path.join(temp, f"upgrade-{i}.json"),
                "NUSA_UPGRADE_ADMIN_PUBKEY": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
                "GENESIS_ALLOCATIONS": genesis, "VALIDATORS": ",".join(vals),
                "VALIDATOR_PRIVKEY": h.KEYS[f"val{i+1}"], "NODE_ID": vals[i],
                "P2P_LISTEN": f"127.0.0.1:{PEERS[i]}",
                "P2P_PEERS": ",".join(f"127.0.0.1:{x}" for j, x in enumerate(PEERS) if i != j),
                "OPERATOR_ADDRESSES": alice, "ORACLE_ADDRESSES": ",".join([alice, bob, vals[0]]),
                "ORACLE_MIN_SUBMITTERS": str(ORACLE_FIXTURE_QUORUM),
                "ORACLE_STALE_SECS": str(ORACLE_FIXTURE_WINDOW),
                "CONSENSUS_ROUND_TIMEOUT_MS": "3000", "MODULE_OP_WAIT_SECS": "60",
                "EPOCH_BLOCKS": "1000", "BRIDGE_THRESHOLD": "2",
                "BRIDGE_EXTERNAL_CHAIN_ID": "ci-synthetic-evm", "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT": "100",
                "BRIDGE_EXTERNAL_CHECKPOINT_HASH": f["checkpoint"],
                "BRIDGE_EXTERNAL_VALIDATORS": ",".join(f["committee"]),
                "BRIDGE_EXTERNAL_THRESHOLD": "2", "BRIDGE_REQUIRE_LIGHT_CLIENT": "1",
                "BRIDGE_EXTERNAL_EVM": "1",
            })
        try:
            nodes = [start(i) for i in range(4)]
            # Native chain id and an EVM address are checked before the
            # signer constructs any transaction. This node has no real funds.
            for p in PORTS:
                require(int(rpc(p, "eth_chainId", []), 16) == CHAIN, "scratch chain ID")
            s = flow.signed
            tok = "0xTOKEN_AUDIT"
            s("alice", "/token/create", {"creator": alice, "name": "Audit", "symbol": "AUDIT",
                                         "total_supply": 5000, "token_type": "ERC20"})
            transfer = {"token_address": tok, "from": alice, "to": bob, "amount": 2000}
            _, replay = s("alice", "/token/transfer", transfer)
            require(flow.token(tok, alice) == 3000 and flow.token(tok, bob) == 2000,
                    "token supply and transfer balances")
            raw, headers, op_id = replay
            code, _, hdr = bench.http_raw(PORTS[2], "POST", "/token/transfer", raw, headers)
            require(code == 401 or (code == 200 and hdr.get("x-nusa-module-op-id") == op_id),
                    "exact signed replay denied or original receipt returned")
            require(flow.token(tok, bob) == 2000, "replay did not credit twice")

            s("alice", "/token/approve", {"token_address": tok, "owner": alice, "spender": bob, "amount": 50})
            s("bob", "/token/transfer-from", {"token_address": tok, "spender": bob,
                                              "from": alice, "to": bob, "amount": 51}, False)
            require(int(flow.get(f"/token/allowance/{tok}/{alice}/{bob}")["allowance"]) == 50,
                    "failed transfer-from leaves allowance")
            s("bob", "/token/transfer-from", {"token_address": tok, "spender": bob,
                                              "from": alice, "to": bob, "amount": 50})
            require(flow.token(tok, bob) == 2050 and flow.token(tok, alice) == 2950
                    and int(flow.get(f"/token/allowance/{tok}/{alice}/{bob}")["allowance"]) == 0,
                    "allowance spent exactly once")

            s("alice", "/dex/pool/create", {"token_a": "ZRAX", "token_b": "AUDIT"})
            s("alice", "/dex/liquidity/add", {"pool_id": "ZRAX-AUDIT", "provider": alice,
                                              "amount_a": 2*UNIT, "amount_b": 1000})
            require(flow.token(tok, alice) == 1950, "DEX liquidity token escrow debited")
            before = flow.get("/dex/pool/ZRAX-AUDIT")
            swap = {"pool_id": "ZRAX-AUDIT", "trader": bob, "token_in": "AUDIT",
                    "amount_in": 100, "min_amount_out": 10*UNIT}
            s("bob", "/dex/swap", swap, False)
            require(flow.get("/dex/pool/ZRAX-AUDIT") == before and flow.token(tok, bob) == 2050,
                    "slippage refusal leaves reserves and balance unchanged")
            swap["min_amount_out"] = 1
            out, _ = s("bob", "/dex/swap", swap)
            after = flow.get("/dex/pool/ZRAX-AUDIT")
            require(flow.token(tok, bob) == 1950 and int(after["reserve_b"]) == int(before["reserve_b"]) + 100
                    and int(after["reserve_a"]) == int(before["reserve_a"]) - int(out["amount_out"])
                    and int(after["reserve_a"]) * int(after["reserve_b"]) >= int(before["reserve_a"]) * int(before["reserve_b"]),
                    "DEX swap reserve accounting and nondecreasing constant product")

            for signer, price in (("alice", 1.20), ("bob", 1.30), ("val1", 1.25)):
                s(signer, "/oracle/price", {"oracle": h.ADDR[signer], "asset": "ZRAX", "price_usd": price})
            sample_start = int(time.time())
            oracle = flow.get("/oracle/price?asset=ZRAX")
            sample_end = int(time.time())
            verify_oracle_fixture(oracle, {alice: 1.20, bob: 1.30, vals[0]: 1.25},
                                  sample_start, sample_end)
            require(True, "three distinct scratch signers form exact fresh oracle median")
            s("alice", "/lending/pool/create", {"operator": alice, "asset": "ZRAX", "collateral_factor": .75})
            supplier_start, borrower_start = flow.balance(alice), flow.balance(bob)
            s("alice", "/lending/supply", {"user": alice, "asset": "ZRAX", "amount": str(2*UNIT)})
            s("bob", "/lending/collateral/deposit", {"user": bob, "asset": "ZRAX", "amount": str(2*UNIT)})
            require(flow.balance(alice) == supplier_start - 2*UNIT
                    and flow.balance(bob) == borrower_start - 2*UNIT,
                    "lending supply and collateral debit exact native units")
            s("bob", "/lending/borrow", {"user": bob, "asset": "ZRAX", "amount": str(3*UNIT)}, False)
            require(flow.balance(bob) == borrower_start - 2*UNIT, "over-limit borrow leaves balance unchanged")
            borrowed, _ = s("bob", "/lending/borrow", {"user": bob, "asset": "ZRAX", "amount": str(UNIT//2)})
            require(int(borrowed["total_borrowed"]) == UNIT//2
                    and flow.balance(bob) == borrower_start - 2*UNIT + UNIT//2,
                    "lending permitted debt and native payout recorded exactly")
            before_denied = flow.balance(bob)
            s("bob", "/lending/collateral/withdraw", {"user": bob, "asset": "ZRAX", "amount": str(2*UNIT)}, False)
            require(flow.balance(bob) == before_denied, "unsafe collateral withdrawal leaves balance unchanged")
            partial, _ = s("bob", "/lending/repay", {"user": bob, "asset": "ZRAX", "amount": str(UNIT//4)})
            require(int(partial["amount"]) == UNIT//4 and int(partial["new_balance"]) >= UNIT//4
                    and flow.balance(bob) == before_denied - UNIT//4,
                    "partial repayment debits exact units with remaining debt including accrued interest")
            before_repay = flow.balance(bob)
            repay, _ = s("bob", "/lending/repay", {"user": bob, "asset": "ZRAX", "amount": str(2*UNIT)})
            paid = int(repay["amount"])
            require(int(repay["new_balance"]) == 0 and UNIT//4 <= paid < 2*UNIT
                    and flow.balance(bob) == before_repay - paid,
                    "overpayment request capped to accrued debt, full repayment exact")
            before_exit = flow.balance(bob)
            s("bob", "/lending/collateral/withdraw", {"user": bob, "asset": "ZRAX", "amount": str(2*UNIT)})
            require(flow.balance(bob) == before_exit + 2*UNIT and flow.balance(bob) == borrower_start - (paid - UNIT//4),
                    "lending exit returns all deposited collateral and accounts for paid interest")

            stable_start = flow.balance(alice)
            stable, _ = s("alice", "/stablecoin/mint", {"user": alice, "nusa_amount": str(UNIT), "nusa_price": 999.0})
            minted = int(stable["nusd_minted"])
            require(minted > 1 and abs(float(stable["price_used"]) - 1.25) < 1e-9
                    and stable["price_source"] == "oracle:median" and flow.balance(alice) == stable_start - UNIT,
                    "stablecoin uses oracle and debits exact native collateral")
            def stable_evidence(collateral, debt):
                stats = flow.get("/stablecoin/stats")
                position = flow.get(f"/stablecoin/position/{alice}")
                verify_stablecoin_fixture(stats, position, user=alice, collateral=collateral,
                                          debt=debt, balance=flow.token("0xTOKEN_ZRAXD", alice))
            stable_evidence(UNIT, minted)
            require(True, "minted stablecoin exact position, supply, reserve and user balance")
            s("alice", "/stablecoin/burn", {"user": alice, "nusd_amount": str(minted+1)}, False)
            stable_evidence(UNIT, minted)
            require(flow.balance(alice) == stable_start - UNIT, "over-burn leaves debt, supply and collateral unchanged")
            part = minted//3
            returned = UNIT*part//minted
            burned, _ = s("alice", "/stablecoin/burn", {"user": alice, "nusd_amount": str(part)})
            require(int(burned["collateral_returned"]) == returned
                    and flow.balance(alice) == stable_start - UNIT + returned,
                    "partial burn returns exact floor-rounded collateral units")
            stable_evidence(UNIT-returned, minted-part)
            require(True, "partial burn preserves remaining exact debt, supply and collateral")
            burned, _ = s("alice", "/stablecoin/burn", {"user": alice, "nusd_amount": str(minted-part)})
            require(int(burned["collateral_returned"]) == UNIT-returned and flow.balance(alice) == stable_start,
                    "stablecoin final exit returns exact remainder without collateral dust")
            stable_evidence(0, 0)
            require(True, "stablecoin final exit zero issued units, debt, collateral and bad debt")

            nft_body = {"collection": "audit", "name": "Test",
                        "description": "Synthetic CI item", "image_uri": "ipfs://audit",
                        "creator": alice, "royalty_percentage": 5.0}
            invalid_royalty, _ = s("alice", "/marketplace/mint", nft_body, False)
            require("royalty_percentage" in invalid_royalty.get("error", ""),
                    "marketplace rejects percentage units above 0.5")
            nft, _ = s("alice", "/marketplace/mint", {**nft_body, "royalty_percentage": 0.05})
            nft_id = nft["token_id"]
            s("alice", "/marketplace/list", {"nft_id": nft_id, "seller": alice, "price": UNIT, "currency": "ZRAX"})
            s("bob", "/marketplace/buy", {"nft_id": nft_id, "buyer": bob, "payment": UNIT})
            nft_state = flow.get(f"/marketplace/nft/{nft_id}")
            require(nft_state["owner"] == bob and nft_state["royalty_percentage"] == 0.05,
                    "NFT sale final owner and five percent royalty")
            s("bob", "/marketplace/buy", {"nft_id": nft_id, "buyer": bob, "payment": UNIT}, False)

            # This is a synthetic committee-attested event, not real Ethereum.
            s("alice", "/bridge/deposit", f["badProof"], False)
            s("alice", "/bridge/deposit", f["oneSigner"], False)
            deposit, _ = s("alice", "/bridge/deposit", f["valid"])
            require(int(deposit["amount"]) == 250000000 and flow.token("0xTOKEN_USDC", bob) == 250000000,
                    "JS committee proof credited exact wrapped-asset units")
            s("alice", "/bridge/deposit", f["replay"], False)
            require(flow.token("0xTOKEN_USDC", bob) == 250000000, "same external event cannot credit twice")
            withdraw = {"withdrawal_id": "ci-withdraw-1", "from_address": bob, "asset": "USDC",
                        "amount": "50000000", "evm_recipient": "0x" + "11"*20}
            s("bob", "/bridge/withdraw", withdraw)
            s("bob", "/bridge/withdraw", withdraw, False)
            require(flow.token("0xTOKEN_USDC", bob) == 200000000
                    and any(x["id"] == withdraw["withdrawal_id"] and x["status"] == "pending"
                            for x in flow.get("/bridge/withdrawals")),
                    "withdrawal burns wrapped units once and remains queued, no external payout")

            before_balance = flow.balance(alice)
            proposal, _ = s("alice", "/governance/create_proposal", {"title": "CI escrow", "description": "test",
                           "proposer": alice, "amount": UNIT, "recipient": bob, "voting_period_days": 7})
            pid = proposal["proposal_id"]
            require(flow.balance(alice) == before_balance - UNIT, "governance escrow debited")
            s("bob", f"/governance/cancel/{pid}", {"proposer": bob}, False)
            s("alice", f"/governance/cancel/{pid}", {"proposer": alice})
            require(flow.balance(alice) == before_balance, "only proposer cancels and receives full escrow")
            s("bob", "/gamefi/player/register", {"address": bob, "username": "ci-audit"})

            # UBI uses a synthetic operator-approved registry identity, not
            # a real WorldID/Passport proof. The daily payout is variable.
            def ubi_status():
                rows = []
                for port in PORTS:
                    code, row, _ = bench.http_raw(port, "GET", f"/ubi/status/{bob}")
                    require(code == 200 and isinstance(row, dict), "UBI account status readable")
                    rows.append(row)
                return rows

            require(all(row.get("verified") is False and row.get("eligible_now") is False
                        for row in ubi_status()), "unverified UBI account is ineligible")
            s("bob", "/ubi/claim", {"address": bob}, False)
            s("alice", "/ubi/verify", {"operator": alice, "address": bob,
                                       "provider": "registry", "proof_id": "ci-audit-bob"})
            require(all(row.get("verified") is True for row in ubi_status()),
                    "operator-approved test identity replicated")
            before_ubi = flow.balance(bob)
            claim, _ = s("bob", "/ubi/claim", {"address": bob})
            amount = int(claim["amount"])
            require(0 < amount <= 5*UNIT and flow.balance(bob) == before_ubi + amount,
                    "UBI payout credits exact variable amount within cap")
            s("bob", "/ubi/claim", {"address": bob}, False)
            require(flow.balance(bob) == before_ubi + amount and all(
                row.get("claim_count") == 1 and int(row.get("total_claimed", 0)) == amount
                and row.get("eligible_now") is False and row.get("cooldown_remaining_secs", 0) > 0
                for row in ubi_status()), "UBI second claim denied and cooldown/status replicated")

            deployment = fixture("evm", "0", "-", "0x"+INITCODE.hex(), str(CHAIN))
            row = flow.evm_receipt(deployment)
            contract = row["contractAddress"]
            require(all(rpc(p, "eth_getCode", [contract, "latest"]) == "0x"+RUNTIME.hex()
                        for p in PORTS), "EVM exact deployed runtime on four validators")
            data = "0x" + (42).to_bytes(32, "big").hex()
            call = fixture("evm", "1", contract, data, str(CHAIN))
            row = flow.evm_receipt(call)
            require(len(row["logs"]) == 1 and row["logs"][0]["address"].lower() == contract.lower(),
                    "EVM actual persisted call log")
            require(all(rpc(p, "eth_getStorageAt", [contract, "0x0", "latest"]) == data
                        for p in PORTS), "EVM committed storage value 42")
            sim = "0x" + (7).to_bytes(32, "big").hex()
            require(rpc(PORTS[0], "eth_call", [{"to": contract, "data": sim}, "latest"]) == sim,
                    "EVM eth_call returns simulation")
            require(all(rpc(p, "eth_getStorageAt", [contract, "0x0", "latest"]) == data
                        for p in PORTS), "EVM eth_call did not mutate committed storage")

            # Restart one of the four with its intact database and check
            # historical financial receipts, state roots and EVM storage.
            height = h.latest(PORTS[0])["height"]
            nodes[3].terminate()
            nodes[3].wait(timeout=10)
            nodes[3] = start(3)
            converge(height)
            for op_id, expected in flow.receipts:
                require(flow.get(f"/module/op/{op_id}") == expected,
                        f"restart recovered exact module receipt {op_id[:12]}")
            require(rpc(PORTS[3], "eth_getStorageAt", [contract, "0x0", "latest"]) == data
                    and flow.token("0xTOKEN_USDC", bob) == 200000000,
                    "restarted validator restored EVM and bridge state")
            print("PASS live four-validator financial/contract audit (synthetic CI only)", flush=True)
        finally:
            for _, proc in reversed(h.procs):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
            h.procs.clear()
            h.stop_postgres()


if __name__ == "__main__":
    main()
