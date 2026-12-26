#!/usr/bin/env python3
"""Live L1/Pg + L2 VM + L3 watchdog smoke test, only dedicated CI scratch."""
import hashlib
import json
import os
import pathlib
import secrets
import sys
import tempfile

import acceptance_phase4 as h
import benchmark_tps as bench

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "l3-ai" / "src"))
from auditor import RollupWatchdogAuditor
from challenge_journal import ChallengeJournal
from nusa_client import NusaClient, NusaKeypair

# (module (func (export "run") (result i32) i32.const 42))
WASM_RETURN_42 = bytes.fromhex("0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b")


def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print("PASS " + label, flush=True)


def main(profile="release", postgres_config=bench.configure_ci_postgres):
    postgres_config()
    h.BIN = str(ROOT / "target" / profile)
    h.ensure_postgres()
    h.fresh_dbs(["nusa_bench_layer_flow"])
    for name in ("alice", "bob"):
        h.ADDR[name] = h.address_of(h.KEYS[name])
    alice, bob = h.ADDR["alice"], h.ADDR["bob"]
    port = 18670
    url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="zarax-layer-flow-") as temp:
        # Test-only independent API credentials; neither printed nor
        # reused beyond this throwaway local node.
        operator_rpc = secrets.token_hex(24)
        watchdog_rpc = secrets.token_hex(24)
        env = {
            "RPC_API_KEY": operator_rpc,
            "RPC_API_KEYS": "",
            "RPC_PUBLIC_API_KEY": "",
            "RPC_WATCHDOG_API_KEY": watchdog_rpc,
            "NUSA_NETWORK": "dev", "NUSA_PRODUCTION": "false",
            "NUSA_CHAIN_ID": "1313376900",
            "VALIDATORS": "", "NUSA_UPGRADE_STATE_FILE": os.path.join(temp, "upgrade.json"),
            "GENESIS_ALLOCATIONS": f"{alice}=1000000000000",
            "MODULE_OP_WAIT_SECS": "60",
        }
        journal = None
        try:
            h.start_node("audit-layer-flow", port, "nusa_bench_layer_flow", env)
            operator = NusaClient(rpc_url=url, api_key=operator_rpc, chain_id=1313376900,
                                  keypair=NusaKeypair.from_hex(h.KEYS["alice"]),
                                  dry_run=False, timeout=85,
                                  nonce_file=os.path.join(temp, "operator-nonce"))
            watchdog = NusaClient(rpc_url=url, api_key=watchdog_rpc, chain_id=1313376900,
                                  keypair=NusaKeypair.from_hex(h.KEYS["bob"]),
                                  dry_run=False, timeout=85,
                                  nonce_file=os.path.join(temp, "watchdog-nonce"))
            # Explicit test-only scope for this disposable local chain;
            # never load a production signer or fingerprint in CI.
            journal_scope = hashlib.sha256(b"zarax-ci-scratch-layer-flow-v1").hexdigest()
            journal_path = os.path.join(temp, "watchdog-challenges.db")
            journal = ChallengeJournal(journal_path, watchdog.chain_id,
                                       watchdog.keypair.address, journal_scope)
            dog = RollupWatchdogAuditor(watchdog, journal)
            code, _, _ = h.http(port, "GET", "/health", headers={"x-api-key": watchdog_rpc})
            require(code == 200, "restricted watchdog credential permits status reads")
            code, _, _ = h.http(port, "GET", "/state/snapshot/export",
                                headers={"x-api-key": watchdog_rpc})
            require(code == 403, "watchdog credential cannot access internal snapshot export")
            code, _, _ = h.http(port, "POST", "/", {"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1},
                                {"x-api-key": watchdog_rpc})
            require(code == 403, "watchdog credential cannot access unrestricted JSON-RPC")

            def op(path, payload, ok=True):
                res = operator.post_signed(path, payload)
                require((res.get("success") is True) == ok,
                        f"{path} {'accepted' if ok else 'denied'}")
                return res.get("data")

            rid = op("/rollups/deploy", {"name": "CI smoke", "rollup_type": "optimistic",
                                         "operator": alice})
            require(isinstance(rid, str), "rollup ID issued")
            op("/rollups/bridge/deposit", {"rollup_id": rid, "address": alice, "amount": 1000})
            require(operator.get_balance(alice) <= 1000000000000 - 1000,
                    "L1 escrow debit after L2 deposit")

            def submit(value, data):
                return op("/rollups/transaction/submit", {"rollup_id": rid, "from": alice,
                                                          "to": bob, "value": value,
                                                          "data": list(data)})
            def batch(root):
                return int(op("/rollups/batch/create", {"rollup_id": rid, "operator": alice,
                                                       "tx_count": 0, "new_state_root": root}))
            txhash = submit(40, WASM_RETURN_42)
            honest = batch("auto")
            before = operator.get_rollup(rid)
            require(any(t.get("tx_hash") == txhash and t.get("execution_output") == "ok:42"
                        for t in before["transactions"]), "L2 actual Wasmtime output ok:42")
            scan = dog.scan_and_challenge(dry_run=True)
            require(not scan["anomalies"] and not scan["challenges"], "L3 honest batch not challenged")
            bad_proof = watchdog.submit_fraud_proof(rid, honest, b"invalid-proof")
            require(bad_proof.get("success") is not True, "L1 refuses invalid fraud proof")
            require(not operator.get_rollup_batch(rid, honest)["reverted"],
                    "honest L2 batch remains intact")
            submit(30, b"")
            dishonest = batch("f" * 64)
            preview = dog.scan_and_challenge(dry_run=True)
            require(any(a["batch_id"] == dishonest for a in preview["anomalies"]),
                    "L3 detects dishonest state root in dry run")
            require(not operator.get_rollup_batch(rid, dishonest)["reverted"],
                    "dry run did not mutate L1")
            stale_observed_snapshot = watchdog.list_rollups()
            actual = dog.scan_and_challenge()
            require(any(c["batch_id"] == dishonest and c["result"].get("success") is True
                        for c in actual["challenges"]), "L3 real scratch signature accepted by L1")
            require(operator.get_rollup_batch(rid, dishonest)["reverted"],
                    "dishonest L2 batch reverted by L1 re-execution")
            require(not operator.get_rollup_batch(rid, honest)["reverted"],
                    "honest predecessor not reverted")
            record = journal.get(rid, dishonest)
            require(record is not None and record["status"] == "receipt_and_reversion_observed",
                    "journal records exact live receipt plus reverted committed batch")
            receipt = watchdog.get_journaled_module_receipt(record["op_id"])
            require(receipt.get("op_id") == record["op_id"]
                    and receipt.get("success") is True
                    and str(receipt.get("height")) == record["receipt_height"],
                    "Python pre-send op ID matches real Rust finalized receipt")

            # Reopen exclusive private journal and verify duplicate prevention
            # against a stale snapshot genuinely observed before the challenge.
            journal.close()
            journal = ChallengeJournal(journal_path, watchdog.chain_id,
                                       watchdog.keypair.address, journal_scope)
            dog = RollupWatchdogAuditor(watchdog, journal)
            real_list = watchdog.list_rollups
            try:
                watchdog.list_rollups = lambda: stale_observed_snapshot
                stale_scan = dog.scan_and_challenge()
                require(not stale_scan["challenges"]
                        and any(l.get("batch_id") == dishonest
                                and l.get("reason") == "challenge_journal_attempt_reserved"
                                for l in stale_scan["coverage_limitations"]),
                        "reopened journal blocks re-signing even on stale observed snapshot")
            finally:
                watchdog.list_rollups = real_list
            fresh_scan = dog.scan_and_challenge()
            require(not fresh_scan["challenges"] and journal.get(rid, dishonest)["op_id"] == record["op_id"],
                    "fresh post-restart scan leaves finalized journal identity unchanged")
            # Rebatch the valid pending transaction after fraud reversion.
            repaired = batch("auto")
            require(repaired > dishonest, "re-batch gets a new ID")
            require(not dog.scan_and_challenge(dry_run=True)["anomalies"],
                    "repaired L2 batch root matches L3 replay")
            # A historical optimistic claim may contain a malformed string.
            # The watchdog must detect a complete deterministic mismatch
            # without copying arbitrary claimed text into signed evidence.
            submit(5, b"")
            malformed_claim = "malformed-scratch-root-" * 128
            malformed = batch(malformed_claim)
            preview = dog.scan_and_challenge(dry_run=True)
            anomaly = next((a for a in preview["anomalies"] if a["batch_id"] == malformed), None)
            require(anomaly is not None and anomaly.get("challenge_eligible") is True
                    and "malformed_non_hex_state_root" in anomaly["reasons"]
                    and anomaly.get("claimed_state_root") is None
                    and anomaly.get("claimed_state_root_length_bytes") == len(malformed_claim.encode("utf-8"))
                    and malformed_claim not in json.dumps(preview),
                    "L3 detects and redacts malformed historical claimed root")
            malformed_actual = dog.scan_and_challenge()
            require(any(c["batch_id"] == malformed and c["result"].get("success") is True
                        for c in malformed_actual["challenges"])
                    and operator.get_rollup_batch(rid, malformed)["reverted"]
                    and not operator.get_rollup_batch(rid, repaired)["reverted"],
                    "bounded malformed-root challenge reverted by L1, predecessor intact")
            malformed_record = journal.get(rid, malformed)
            require(malformed_record is not None
                    and malformed_record["status"] == "receipt_and_reversion_observed",
                    "journal verifies redacted historical malformed-root challenge receipt")
            repaired_again = batch("auto")
            require(repaired_again > malformed and not dog.scan_and_challenge(dry_run=True)["anomalies"],
                    "repaired malformed-root batch converges to honest replay")
            print("PASS live L1/L2/L3 scratch flow (no external network or assets)", flush=True)
        finally:
            if journal is not None:
                journal.close()
            for _, proc in reversed(h.procs):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        proc.kill()
                        proc.wait(timeout=5)
            h.procs.clear()
            h.stop_postgres()


if __name__ == "__main__":
    main()
