#!/usr/bin/env python3
"""Live L1/Pg + L2 VM + L3 watchdog smoke test, only dedicated CI scratch."""
import argparse
import hashlib
import json
import os
import pathlib
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import urlencode
import urllib.request
import urllib.error

import acceptance_phase4 as h
import benchmark_tps as bench

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "l3-ai" / "src"))
from auditor import RollupWatchdogAuditor
from challenge_journal import ChallengeJournal
from nusa_client import NusaClient, NusaKeypair
from wasm_replay_worker import run_offline_observation
from retained_replay_collector import CapturedPage, MAX_PAGE_BYTES, collect_replay_pages
from retained_replay_anchor import (bind_retained_replay, rollup_row_key, MAX_PROOF_RESPONSE_BYTES,
                                    CapturedAnchor, corroborate_retained_replays)
from wasm_replay_protocol import prepare_replay_request

# (module (func (export "run") (result i32) i32.const 42))
WASM_RETURN_42 = bytes.fromhex("0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b")


def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print("PASS " + label, flush=True)


def main(profile="release", postgres_config=bench.configure_ci_postgres, require_replay_worker=False,
         recovery_rehearsal=None):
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
        # Independently pinned test-only genesis for this disposable chain;
        # never learn the expected value from the very endpoint being checked.
        journal_scope = hashlib.sha256(b"zarax-ci-scratch-layer-flow-v1").hexdigest()
        env = {
            "RPC_API_KEY": operator_rpc,
            "RPC_API_KEYS": "",
            "RPC_PUBLIC_API_KEY": "",
            "RPC_WATCHDOG_API_KEY": watchdog_rpc,
            "NUSA_NETWORK": "dev", "NUSA_PRODUCTION": "false",
            "NUSA_CHAIN_ID": "1313376900",
            "NUSA_GENESIS_HASH": "0x" + journal_scope,
            "VALIDATORS": "", "NUSA_UPGRADE_STATE_FILE": os.path.join(temp, "upgrade.json"),
            "GENESIS_ALLOCATIONS": f"{alice}=1000000000000",
            "MODULE_OP_WAIT_SECS": "60",
        }
        journal = None
        try:
            node = h.start_node("audit-layer-flow", port, "nusa_bench_layer_flow", env)
            operator = NusaClient(rpc_url=url, api_key=operator_rpc, chain_id=1313376900,
                                  keypair=NusaKeypair.from_hex(h.KEYS["alice"]),
                                  dry_run=False, timeout=85,
                                  nonce_file=os.path.join(temp, "operator-nonce"))
            watchdog = NusaClient(rpc_url=url, api_key=watchdog_rpc, chain_id=1313376900,
                                  keypair=NusaKeypair.from_hex(h.KEYS["bob"]),
                                  dry_run=False, timeout=85,
                                  nonce_file=os.path.join(temp, "watchdog-nonce"))
            # Prove the scoped read matches an independently supplied pin
            # and that a wrong genesis cannot pass the live service gate.
            require(watchdog.verify_chain_identity(journal_scope) is None,
                    "restricted watchdog reads pinned scratch genesis and chain ID")
            try:
                watchdog.verify_chain_identity("0" * 64 if journal_scope != "0" * 64 else "f" * 64)
            except RuntimeError as exc:
                require(str(exc) == "reported chain identity does not match pin",
                        "wrong genesis pin refused before any journal reservation")
            else:
                raise RuntimeError("wrong genesis pin unexpectedly accepted")
            journal_path = os.path.join(temp, "watchdog-challenges.db")
            require(not os.path.exists(journal_path), "wrong-pin probe created no challenge journal")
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
            # The private audit input route is never exposed to the scoped
            # watchdog, nor should pages themselves be considered proof.
            def audit_page(section="manifest", snapshot=None, cursor=None, key=operator_rpc):
                params = {"rollup_id": rid, "batch_id": str(honest), "section": section}
                if snapshot is not None: params["snapshot"] = snapshot
                if cursor is not None: params["cursor"] = cursor
                # Only the disposable loopback CI fixture captures raw pages.
                # Limit the read before parsing and retain exact bytes separately.
                req = urllib.request.Request(url + "/state/rollup-replay/page?" + urlencode(params),
                                             headers={"x-api-key":key})
                try:
                    response = urllib.request.urlopen(req, timeout=30)
                except urllib.error.HTTPError as exc:
                    response = exc
                with response as r:
                    raw = r.read(MAX_PAGE_BYTES + 1)
                    if len(raw) > MAX_PAGE_BYTES:
                        raise RuntimeError("scratch replay page exceeds budget")
                    try:
                        parsed = json.loads(raw)
                    except (UnicodeError, ValueError):
                        if r.status == 200:
                            raise
                        parsed = None
                    return r.status, parsed, {k.lower():v for k,v in r.headers.items()}, raw
            code, _, _, _ = audit_page(key=watchdog_rpc)
            require(code in (401,403), "restricted watchdog cannot read private rollup replay pages")
            code, manifest, headers, raw = audit_page()
            require(code == 200 and headers.get("cache-control") == "no-store"
                    and manifest["coverage"] == "retained_unverified"
                    and manifest["scope"] == "node_local_retained_data_not_cryptographic_availability",
                    "operator private replay manifest labels local coverage only")
            cursor_token = manifest["snapshot"]
            capture = [CapturedPage(rid, str(honest), "manifest", None, None, code, raw)]
            def fixture_rows(section, page_manifest=manifest, recording=capture):
                token = page_manifest["snapshot"]
                rows=[]; cursor=None; visited=set()
                for _ in range(20):
                    code, page, _, raw = audit_page(section, token, cursor)
                    recording.append(CapturedPage(rid, str(honest), section, token, cursor, code, raw))
                    if code != 200 or page.get("snapshot") != token or page.get("batch") != page_manifest["batch"]:
                        raise RuntimeError("scratch replay page stale/inconsistent")
                    rows.extend(page["rows"])
                    if page["next_cursor"] is None:
                        if not page["section_exhausted"]: raise RuntimeError("incomplete scratch replay page")
                        return rows
                    cursor=page["next_cursor"]
                    if cursor in visited: raise RuntimeError("cyclic scratch replay page")
                    visited.add(cursor)
                raise RuntimeError("scratch replay page count exceeded")
            raw_txs=fixture_rows("transactions"); bal=fixture_rows("prestate_balances"); storage=fixture_rows("prestate_storage")
            indices=[row["source_index"] for row in raw_txs]
            require(len(raw_txs) == manifest["batch"]["tx_count"] == 1
                    and indices == sorted(set(indices)) and raw_txs[0]["tx_hash"] == txhash
                    and "execution_output" not in raw_txs[0]
                    and len(bal) == manifest["batch"]["prestate_balance_count"] == len({r["key"] for r in bal})
                    and len(storage) == manifest["batch"]["prestate_storage_count"] == len({r["key"] for r in storage}),
                    "complete known scratch replay page counts and ordered input, no reported outputs")
            paged_state={"balances":{r["key"]:r["value"] for r in bal},"storage":{r["key"]:r["value"] for r in storage}}
            paged_txs=[{**t,"data":list(bytes.fromhex(t["data_hex"]))} for t in raw_txs]
            # Differentially replay the known actual committed fixture via the
            # separate local process. Provenance outside this fixture is not authenticated.
            worker = (ROOT / "target" / profile / "l2_replay_worker").resolve()
            if worker.is_file():
                with worker.open("rb") as f:
                    digest = hashlib.file_digest(f, "sha256").hexdigest()
                fingerprint = subprocess.check_output([str(worker), "--rules-fingerprint"],
                                                      text=True, timeout=10).strip()
                committed = operator.get_rollup_batch(rid, honest)
                require(paged_state == committed["pre_batch_state"]
                        and paged_state["balances"].get(alice) == "1000"
                        and paged_txs[0]["data"] == list(WASM_RETURN_42),
                        "known scratch WASM prestate and ordered transaction available")
                collected = collect_replay_pages(iter(capture), rollup_id=rid, batch_id=str(honest),
                                                 rules_fingerprint=fingerprint)
                expected = prepare_replay_request(fingerprint, committed["prev_state_root"], paged_state, paged_txs)
                require((collected.request_id, collected.request) == expected
                        and collected.claimed_root == committed["state_root"]
                        and not collected.usable_for_challenge,
                        "offline collector validates actual retained pages and exact worker request")
                # The known disposable node's finalized stored root is the
                # checkpoint for THIS integration fixture only. An operational
                # verifier must receive the checkpoint from an independent
                # certified-header verification process, not the data node.
                status, checkpoint, _ = h.http(port, "GET", "/module/state-hash",
                                                headers={"x-api-key":operator_rpc})
                require(status == 200 and checkpoint["height"] == int(collected.tip_height)
                        and checkpoint["tip_hash"] == collected.tip_hash
                        and checkpoint["stored_module_state_hash"] == checkpoint["module_state_hash"],
                        "scratch retained row anchored to matching committed L1 tip")
                proof_path = "/v1/state/proof?" + urlencode({"key":rollup_row_key(rid)})
                def fixture_proof():
                    req = urllib.request.Request(url + proof_path, headers={"x-api-key":operator_rpc})
                    with urllib.request.urlopen(req,timeout=30) as response:
                        raw = response.read(MAX_PROOF_RESPONSE_BYTES+1)
                        if response.status != 200 or len(raw)>MAX_PROOF_RESPONSE_BYTES:
                            raise RuntimeError("scratch committed row proof unavailable")
                        return raw
                raw_proof = fixture_proof()
                bound = bind_retained_replay(collected=collected,rollup_id=rid,batch_id=str(honest),
                    rules_fingerprint=fingerprint,raw_proof=raw_proof,trusted_height=checkpoint["height"],
                    trusted_tip_hash=checkpoint["tip_hash"],trusted_root=checkpoint["stored_module_state_hash"])
                require(bound.request_id == collected.request_id and not bound.usable_for_challenge,
                        "existing Rust Merkle proof binds exact retained inputs at supplied scratch L1 root")
                # Two separate actual collections from the SAME disposable node.
                # This demonstrates API integration, not independent availability.
                code2, manifest2, _, raw2 = audit_page()
                require(code2 == 200, "second scratch replay capture available")
                capture2 = [CapturedPage(rid, str(honest), "manifest", None, None, code2, raw2)]
                for section in ("transactions", "prestate_balances", "prestate_storage"):
                    fixture_rows(section, manifest2, capture2)
                collected2 = collect_replay_pages(iter(capture2), rollup_id=rid,
                    batch_id=str(honest), rules_fingerprint=fingerprint)
                corroborated = corroborate_retained_replays(captures=(
                    CapturedAnchor("scratch-read-one", collected, raw_proof),
                    CapturedAnchor("scratch-read-two", collected2, fixture_proof())),
                    rollup_id=rid, batch_id=str(honest), rules_fingerprint=fingerprint,
                    trusted_height=checkpoint["height"], trusted_tip_hash=checkpoint["tip_hash"],
                    trusted_root=checkpoint["stored_module_state_hash"])
                require(corroborated.request_id == collected.request_id
                        and corroborated.capture_count == 2
                        and not corroborated.independently_authenticated_sources
                        and not corroborated.usable_for_challenge,
                        "two actual same-node captures corroborate exact retained replay, non-authorizing")
                observed = run_offline_observation(executable=worker, expected_sha256=digest,
                    rules_fingerprint=fingerprint, prev_root=committed["prev_state_root"],
                    pre_state=paged_state, txs=paged_txs)
                require(observed.get("worker_status") == "computed"
                        and observed.get("state_root") == committed["state_root"]
                        and observed.get("usable_for_challenge") is False,
                        "separate offline Rust worker matches committed WASM batch root, non-authorizing")
            elif require_replay_worker:
                raise RuntimeError("required scratch replay worker not built")
            scan = dog.scan_and_challenge(dry_run=True)
            require(not scan["anomalies"] and not scan["challenges"], "L3 honest batch not challenged")
            bad_proof = watchdog.submit_fraud_proof(rid, honest, b"invalid-proof")
            require(bad_proof.get("success") is not True, "L1 refuses invalid fraud proof")
            require(not operator.get_rollup_batch(rid, honest)["reverted"],
                    "honest L2 batch remains intact")
            submit(30, b"")
            stale_status, _, _, _ = audit_page("transactions", cursor_token)
            require(stale_status == 409, "committed change invalidates previous private replay cursor")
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
            if recovery_rehearsal is not None:
                # Only audit_local's fresh private cluster may supply this
                # optional database-only recovery drill. No live keys or
                # write/signing operations after the backup point.
                def read_recovery_observation():
                    status, root, _ = h.http(port, "GET", "/module/state-hash",
                                             headers={"x-api-key":operator_rpc})
                    tip = operator.get_latest_block()
                    require(status == 200 and root["height"] == tip["height"]
                            and root["tip_hash"] == tip["hash"]
                            and root["merkle_root_committed"] is True
                            and root["stored_module_state_hash"] == root["module_state_hash"]
                            and root["height"] > 0, "recovery observe exact committed scratch tip")
                    receipts = [watchdog.get_journaled_module_receipt(row["op_id"])
                                for row in (record, malformed_record)]
                    require(all(r.get("success") is True and r.get("op_id") == row["op_id"]
                                for r, row in zip(receipts, (record, malformed_record))),
                            "recovery observe both actual committed fraud-proof receipts")
                    return {"tip": tip, "root": root,
                            "balances": [operator.get_balance(a) for a in (alice,bob)],
                            "sequences": [operator.get_sequence(a) for a in (alice,bob)],
                            "rollup": operator.get_rollup(rid), "receipts": receipts}
                recovery_rehearsal(node, env, port, read_recovery_observation)
                # Separate local watchdog-journal backup rehearsal. The
                # original exclusive journal is closed, then copied by the
                # SQLite backup API into a new private scratch file. No
                # client, signing, challenge, or live watchdog uses the copy.
                saved = [journal.get(rid, batch_id) for batch_id in (dishonest, malformed)]
                require(saved == [record, malformed_record]
                        and journal.reserved(rid, dishonest)
                        and journal.reserved(rid, malformed),
                        "scratch journal retains both exact original reservations")
                journal.close()
                journal = None
                restored_path = pathlib.Path(temp) / "watchdog-restored.db"
                fd = os.open(restored_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
                src_db = sqlite3.connect(pathlib.Path(journal_path).as_uri() + "?mode=ro", uri=True)
                try:
                    dst_db = sqlite3.connect(restored_path)
                    try:
                        src_db.backup(dst_db)
                    finally:
                        dst_db.close()
                finally:
                    src_db.close()
                recovered = ChallengeJournal(str(restored_path), watchdog.chain_id,
                                             watchdog.keypair.address, journal_scope)
                try:
                    require([recovered.get(rid, batch_id) for batch_id in (dishonest, malformed)] == saved
                            and all(recovered.reserved(rid, batch_id) for batch_id in (dishonest, malformed)),
                            "restored scratch watchdog journal retains exact receipts and reservations")
                    # This is only a local SQLite constraint check, NOT a
                    # signing operation or resubmission of a challenge.
                    try:
                        recovered.reserve(rid, dishonest, record["root_digest"], record["op_id"])
                    except sqlite3.IntegrityError:
                        require(recovered.get(rid, dishonest) == record,
                                "restored scratch journal refuses duplicate local reservation")
                    else:
                        raise RuntimeError("restored scratch journal accepted duplicate reservation")
                finally:
                    recovered.close()
                try:
                    wrong = ChallengeJournal(str(restored_path), watchdog.chain_id,
                                             watchdog.keypair.address, "0" * 64)
                except RuntimeError as exc:
                    require(str(exc) == "journal scope mismatch",
                            "restored scratch journal refuses different network fingerprint")
                else:
                    wrong.close()
                    raise RuntimeError("restored scratch journal accepted different network fingerprint")
                journal = ChallengeJournal(journal_path, watchdog.chain_id,
                                           watchdog.keypair.address, journal_scope)
                require([journal.get(rid, batch_id) for batch_id in (dishonest, malformed)] == saved,
                        "original scratch watchdog journal unchanged after backup")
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
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-replay-worker", action="store_true")
    main(require_replay_worker=parser.parse_args().require_replay_worker)
