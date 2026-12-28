"""Offline journal and exact module-op identity regression fixtures."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import auditor
import challenge_journal
from challenge_journal import ChallengeJournal, module_op_id
import nusa_client


def _reference_id(path, body, headers):
    # Independent fixture encoding of the Rust ModuleOp::id field order.
    domain = b"nusa-module-op:v1"
    fields = [path.encode(), b"", body, headers["x-nusa-signer"].encode(),
              headers["x-nusa-pubkey"].encode(), headers["x-nusa-signature"].encode()]
    return "0x" + hashlib.sha256(domain + b"".join(struct.pack(">Q", len(f)) + f for f in fields)
                                 + struct.pack(">QqI", int(headers["x-nusa-nonce"]),
                                               int(headers["x-nusa-timestamp"]),
                                               int(headers["x-nusa-chain-id"]))).hexdigest()


def _rollup():
    root = "f" * 64
    return {"rollup_id": "r1", "rollup_type": "Optimistic", "active": True,
            "state_root": root, "next_batch_id": 2, "pruned_through_batch_id": 0,
            "batches": [{"batch_id": 1, "state_root": root, "prev_state_root": "genesis_root",
                         "tx_count": 1, "finalized": False, "reverted": False,
                         "timestamp": 1800000000, "challenge_period_end": 1800000000+604800,
                         "pre_batch_state": {"balances": {"alice": 10}, "storage": {}}}],
            "transactions": [{"batch_id": 1, "tx_hash": "t1", "from":"alice","to":"bob","value":1,"data":[]}]}


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "journal.db")
        self.key = nusa_client.NusaKeypair.from_hex("05"*32)
        self.chain = 1313376900
        self.fp = "a" * 64
        self.journal = ChallengeJournal(self.path, self.chain, self.key.address, self.fp)
        self.root = "f"*64
        self.digest = hashlib.sha256(self.root.encode()).hexdigest()

    def tearDown(self):
        self.journal.close()
        self.temp.cleanup()

    def restart(self):
        self.journal.close()
        self.journal = ChallengeJournal(self.path, self.chain, self.key.address, self.fp)

    def test_exact_ed25519_module_op_id_matches_independent_rust_encoding_fixture(self):
        body = json.dumps({"rollup_id":"r1","batch_id":1,"proof":[1,2]},
                          separators=(",", ":")).encode()
        headers = self.key.sign_http_headers("POST","/rollups/proof/fraud",body,
                                           123,1700000000,chain_id=self.chain)
        expected = _reference_id("/rollups/proof/fraud",body,headers)
        self.assertEqual(module_op_id("/rollups/proof/fraud",body,headers),expected)
        self.assertEqual(module_op_id("/rollups/proof/fraud",body,headers),
                         "0xc0e60917fe0fac7ecd5878f8e361bdbbcad58db0e9e667a5ceead4de0658cb25")

    def test_exclusive_private_storage_scope_and_restart_no_duplicate(self):
        op_id = "0x" + "1"*64
        self.journal.reserve("r1",1,self.digest,op_id)
        with self.assertRaises((RuntimeError, OSError)):
            ChallengeJournal(self.path,self.chain,self.key.address,self.fp)
        self.restart()
        self.assertTrue(self.journal.reserved("r1",1))
        self.assertEqual(self.journal.pending()[0]["op_id"],op_id)
        with self.assertRaises(Exception):
            self.journal.reserve("r1",1,self.digest,"0x"+"2"*64)
        self.journal.close()
        with self.assertRaises(RuntimeError):
            ChallengeJournal(self.path,self.chain+1,self.key.address,self.fp)
        os.chmod(self.path,0o644)
        with self.assertRaises(RuntimeError):
            ChallengeJournal(self.path,self.chain,self.key.address,self.fp)
        os.chmod(self.path,0o600)
        self.journal = ChallengeJournal(self.path,self.chain,self.key.address,self.fp)

    def test_corruption_fails_closed_without_replacing_existing_data(self):
        self.journal.close()
        Path(self.path).write_bytes(b"not a sqlite database")
        with self.assertRaises(Exception):
            ChallengeJournal(self.path,self.chain,self.key.address,self.fp)
        self.assertEqual(Path(self.path).read_bytes(),b"not a sqlite database")

    def test_pending_receipt_success_alone_not_reverted_and_root_conflict(self):
        op_id = "0x" + "2"*64
        self.journal.reserve("r1",1,self.digest,op_id)
        receipt = {"op_id":op_id,"height":10,"success":True}
        self.assertEqual(self.journal.observe(op_id,receipt,None),"receipt_success_pending_state")
        bad_batch = {"batch_id":"1","state_root":"e"*64,"reverted":True,"finalized":False}
        self.assertEqual(self.journal.observe(op_id,None,bad_batch),"receipt_success_pending_state")
        good_batch = {**bad_batch,"state_root":self.root}
        self.assertEqual(self.journal.observe(op_id,None,good_batch),"receipt_and_reversion_observed")
        self.assertEqual(self.journal.pending_count(),0)
        self.restart()
        self.assertTrue(self.journal.reserved("r1",1))
        self.assertEqual(self.journal.get("r1",1)["status"],"receipt_and_reversion_observed")

    def test_unattributed_reversion_and_rejected_receipt_do_not_claim_own_success(self):
        op_id = "0x" + "3"*64
        self.journal.reserve("r1",1,self.digest,op_id)
        batch = {"batch_id":1,"state_root":self.root,"reverted":True,"finalized":False}
        self.assertEqual(self.journal.observe(op_id,{"op_id":"wrong","success":True,"height":5},batch),
                         "reversion_unattributed")
        op2 = "0x"+"4"*64
        self.journal.reserve("r2",1,self.digest,op2)
        receipt = {"op_id":op2,"height":3,"success":False}
        self.assertEqual(self.journal.observe(op2,receipt,None),"receipt_rejected")
        self.assertTrue(self.journal.reserved("r2",1))

    def test_bounded_records_fail_closed_without_replacing_unknown(self):
        with mock.patch.object(challenge_journal,"MAX_JOURNAL_RECORDS",2):
            self.journal.reserve("r1",1,self.digest,"0x"+"1"*64)
            self.journal.reserve("r2",1,self.digest,"0x"+"2"*64)
            with self.assertRaises(RuntimeError):
                self.journal.reserve("r3",1,self.digest,"0x"+"3"*64)
        self.assertEqual(self.journal.pending_count(),2)

    def test_live_post_timeout_reservation_written_before_send_and_restart_blocks_resend(self):
        import httpx
        client = nusa_client.NusaClient(rpc_url="http://fixture.local",api_key="dummy-fixture-key",
                                      chain_id=self.chain,keypair=self.key,dry_run=False)
        client.list_rollups=lambda:[_rollup()]
        sent = []
        post_headers = []
        real_client = httpx.Client
        def handler(req):
            if req.url.path == "/v1/chain/identity":
                return httpx.Response(200,json={"chain_id":self.chain,"height":0,"genesis_hash":"0x"+self.fp})
            if req.method == "POST":
                self.assertEqual(req.url.path,"/rollups/proof/fraud")
                op_id = _reference_id(req.url.path,req.content,req.headers)
                self.assertEqual(self.journal.get("r1",1)["op_id"],op_id)
                sent.append(op_id)
                post_headers.append(req.headers["x-nusa-signature"])
                raise httpx.ReadTimeout("synthetic network timeout")
            if req.url.path.startswith("/module/op/"):
                return httpx.Response(200,json={"error":"pending or unknown"})
            if req.url.path=="/rollups/r1/batch/1":
                return httpx.Response(200,json={"success":True,"data":_rollup()["batches"][0]})
            raise AssertionError("unexpected endpoint")
        with mock.patch.object(nusa_client.httpx,"Client",side_effect=lambda **kw:real_client(
                transport=httpx.MockTransport(handler),**kw)):
            result=auditor.RollupWatchdogAuditor(client,self.journal).scan_and_challenge()
            self.assertFalse(result["challenges"][0]["result"]["success"])
            self.assertEqual(len(sent),1)
            self.restart()
            repeated=auditor.RollupWatchdogAuditor(client,self.journal).scan_and_challenge()
            self.assertFalse(repeated["challenges"])
            self.assertIn("challenge_journal_attempt_reserved",[x["reason"] for x in repeated["coverage_limitations"]])
            self.assertEqual(len(sent),1)
        data=Path(self.path).read_bytes()
        self.assertNotIn(b"dummy-fixture-key",data)
        self.assertNotIn(post_headers[0].encode(),data)
        self.assertNotIn(b'"proof":',data)

    def test_journaled_live_success_requires_exact_receipt_and_fresh_committed_batch(self):
        import httpx
        client=nusa_client.NusaClient(rpc_url="http://fixture.local",chain_id=self.chain,keypair=self.key,dry_run=False)
        client.list_rollups=lambda:[_rollup()]
        real_client=httpx.Client
        current={"op_id":None}
        def handler(req):
            if req.url.path == "/v1/chain/identity":
                return httpx.Response(200,json={"chain_id":self.chain,"height":0,"genesis_hash":"0x"+self.fp})
            if req.method=="POST":
                op_id=_reference_id(req.url.path,req.content,req.headers)
                current["op_id"]=op_id
                return httpx.Response(200,headers={"x-nusa-module-op-id":op_id},json={"success":True})
            if req.url.path=="/module/op/"+current["op_id"]:
                return httpx.Response(200,json={"op_id":current["op_id"],"height":15,"success":True})
            if req.url.path=="/rollups/r1/batch/1":
                return httpx.Response(200,json={"success":True,"data":{**_rollup()["batches"][0],"reverted":True}})
            raise AssertionError("unexpected endpoint")
        with mock.patch.object(nusa_client.httpx,"Client",side_effect=lambda **kw:real_client(
                transport=httpx.MockTransport(handler),**kw)):
            result=auditor.RollupWatchdogAuditor(client,self.journal).scan_and_challenge()
        self.assertEqual(result["challenges"][0]["result"]["journal_status"],"receipt_and_reversion_observed")
        self.assertTrue(result["challenges"][0]["result"]["success"])


    def test_wrong_genesis_blocks_scanning_and_reservation(self):
        import httpx
        client=nusa_client.NusaClient(rpc_url="http://fixture.local",chain_id=self.chain,keypair=self.key,dry_run=False)
        client.list_rollups=lambda: self.fail("must not scan mismatched endpoint")
        real_client=httpx.Client
        def handler(req):
            self.assertEqual(req.url.path,"/v1/chain/identity")
            return httpx.Response(200,json={"chain_id":self.chain,"height":0,"genesis_hash":"0x"+"f"*64})
        with mock.patch.object(nusa_client.httpx,"Client",side_effect=lambda **kw:real_client(transport=httpx.MockTransport(handler),**kw)):
            result=auditor.RollupWatchdogAuditor(client,self.journal).scan_and_challenge()
        self.assertEqual(result["error"],"chain_identity_unavailable_or_mismatch")
        self.assertFalse(result["coverage_complete"])
        self.assertFalse(result["challenges"])
        self.assertEqual(self.journal.pending_count(),0)

    def test_identity_changes_before_signing_no_reservation(self):
        import httpx
        client=nusa_client.NusaClient(rpc_url="http://fixture.local",chain_id=self.chain,keypair=self.key,dry_run=False)
        client.list_rollups=lambda:[_rollup()]
        real_client=httpx.Client
        checked=[]
        def handler(req):
            self.assertEqual(req.url.path,"/v1/chain/identity")
            checked.append(1)
            return httpx.Response(200,json={"chain_id":self.chain if len(checked)==1 else self.chain+1,"height":0,"genesis_hash":"0x"+self.fp})
        with mock.patch.object(nusa_client.httpx,"Client",side_effect=lambda **kw:real_client(transport=httpx.MockTransport(handler),**kw)):
            result=auditor.RollupWatchdogAuditor(client,self.journal).scan_and_challenge()
        self.assertEqual(len(checked),2)
        self.assertEqual(result["error"],"chain_identity_unavailable_or_mismatch")
        self.assertFalse(result["challenges"])
        self.assertEqual(self.journal.pending_count(),0)


if __name__ == "__main__":
    unittest.main()
