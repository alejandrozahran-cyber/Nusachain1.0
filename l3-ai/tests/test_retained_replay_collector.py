"""Synthetic offline page captures; no RPC or challenge authority."""
from dataclasses import replace
import json
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent / "src"))
from retained_replay_collector import (
    CapturedPage, collect_replay_pages, SCOPE, ReplayProtocolError,
)
from wasm_replay_protocol import prepare_replay_request

PIN = "a"*64
ROOT = "b"*64
TOKEN = "synthetic:opaque"
WASM = bytes.fromhex("0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b")

def fixture():
    def root(s): return dict(value=s,byte_length=len(s),redacted=False)
    batch = dict(tx_count=2,rollup_type="Optimistic",timestamp="12",challenge_period_end="99",
                 finalized=False,reverted=False,previous_root=root("genesis_root"),claimed_root=root(ROOT),
                 prestate_present=True,prestate_balance_count=2,prestate_storage_count=2,
                 transaction_vector_length=260)
    retention = dict(enabled=True,retention_secs=100,max_retained_batches=100,
                     pruned_through_batch_id="0",next_batch_id="2",retained_batches=1)
    common = dict(version=1,snapshot=TOKEN,tip_height="2",tip_hash="fixture-tip",rollup_id="rid",
                  batch_id="1",scope=SCOPE,coverage="retained_unverified",batch=batch,retention=retention)
    def tx(index,h,data=b""): return dict(source_index=index,tx_hash=h,**{"from":"alice","to":"bob"},value="1",data_hex=data.hex())
    def kv(k,v): return dict(key=k,value=v)
    def record(section,rows,cur=None,nxt=None):
        body = json.dumps(dict(common,section=section,rows=rows,next_cursor=nxt,section_exhausted=nxt is None)).encode()
        return CapturedPage("rid","1",section,None if section=="manifest" else TOKEN,cur,200,body)
    return [record("manifest",[]),
            record("transactions",[],nxt="256"),
            record("transactions",[tx(256,"hash1",WASM),tx(259,"hash2")],cur="256"),
            record("prestate_balances",[kv("alice","10")],nxt="alice"),
            record("prestate_balances",[kv("bob","0")],cur="alice"),
            record("prestate_storage",[kv("x",""),kv("é","value")])]

def modify(record, fn):
    obj=json.loads(record.body)
    fn(obj)
    return replace(record,body=json.dumps(obj).encode())

def collect(records):
    return collect_replay_pages(records,rollup_id="rid",batch_id="1",rules_fingerprint=PIN)

class CollectorTests(unittest.TestCase):
    def test_sparse_pages_exact_request(self):
        observed=collect(iter(fixture()))
        expect=prepare_replay_request(PIN,"genesis_root",{"balances":{"alice":"10","bob":"0"},
            "storage":{"x":"","é":"value"}},[{"tx_hash":"hash1","from":"alice","to":"bob","value":"1","data":list(WASM)},
            {"tx_hash":"hash2","from":"alice","to":"bob","value":"1","data":[]}])
        self.assertEqual((observed.request_id,observed.request),expect)
        self.assertEqual(observed.claimed_root,ROOT)
        self.assertFalse(observed.usable_for_challenge)

    def test_never_partial_or_stale(self):
        records=fixture()
        for n in range(len(records)):
            with self.assertRaises(ReplayProtocolError): collect(records[:n])
        for status in (409,410,422,429,503,404,401):
            records=fixture(); records[1]=replace(records[1],status=status)
            with self.assertRaises(ReplayProtocolError): collect(records)
        for key,value in (("snapshot","changed"),("tip_height","3"),("tip_hash","changed"),("scope","public"),("coverage","pruned")):
            records=fixture(); records[2]=modify(records[2],lambda x:x.update({key:value}))
            with self.assertRaises(ReplayProtocolError): collect(records)

    def test_order_cursor_and_schema(self):
        for index, change in [
            (2,lambda x:x["rows"].reverse()),
            (2,lambda x:x["rows"][0].update(source_index=255)),
            (2,lambda x:x["rows"][1].update(tx_hash="hash1")),
            (2,lambda x:x["rows"][0].update(data_hex="0 00")),
            (2,lambda x:x["rows"][0].update(execution_output="forged")),
            (2,lambda x:x["rows"].pop()),
            (1,lambda x:x.update(next_cursor="257")),
            (1,lambda x:x.update(next_cursor="0")),
            (3,lambda x:x.update(next_cursor="bob")),
            (4,lambda x:x["rows"][0].update(key="alice")),
            (5,lambda x:x["rows"].reverse()),
        ]:
            records=fixture(); records[index]=modify(records[index],change)
            with self.subTest(index=index),self.assertRaises(ReplayProtocolError): collect(records)
        records=fixture();records[2]=replace(records[2],cursor="1")
        with self.assertRaises(ReplayProtocolError): collect(records)
        with self.assertRaises(ReplayProtocolError): collect(fixture()+[fixture()[0]])

    def test_manifest_and_budgets(self):
        for key,value in (("prestate_present",False),("reverted",True),("rollup_type","ZkRollup"),
                          ("transaction_vector_length",1000001),("tx_count",0),
                          ("prestate_balance_count",100001),("claimed_root",{"value":None,"redacted":True,"byte_length":999})):
            records=fixture(); records[0]=modify(records[0],lambda x:x["batch"].update({key:value}))
            with self.assertRaises(ReplayProtocolError): collect(records)
        for lim,value in (("MAX_PAGE_BYTES",10),("MAX_CAPTURE_BYTES",100),("MAX_PAGES",2),("MAX_REPLAY_RAW_BYTES",10)):
            with patch("retained_replay_collector."+lim,value),self.assertRaises(ReplayProtocolError):
                collect(fixture())
        records=fixture(); records[0]=replace(records[0],body=b'{"version":1,'+records[0].body[1:])
        with self.assertRaises(ReplayProtocolError): collect(records)

if __name__ == "__main__": unittest.main()
