"""Offline synthetic Merkle fixtures, no node or challenge authority."""
from dataclasses import replace
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent / "src"))
import nusa_client
from retained_replay_anchor import (bind_retained_replay, leaf_hash, node_hash,
                                    rollup_row_key, ReplayProtocolError, SCHEME,
                                    CapturedAnchor, corroborate_retained_replays)
from retained_replay_collector import CollectedReplay
from wasm_replay_protocol import prepare_replay_request

PIN="a"*64
ROLLUP="rid:é"
HEIGHT=7
TIP="0x"+"1"*64
CLAIM="b"*64
STATE={"balances":{"alice":"100","bob":"0"},"storage":{}}
TX={"tx_hash":"tx-fixture","from":"alice","to":"bob","value":"1","data":[0,97,115,109]}


def material():
    rid,request=prepare_replay_request(PIN,"genesis_root",STATE,[TX])
    collected=CollectedReplay(rid,request,CLAIM,str(HEIGHT),TIP,1)
    rollup={"rollup_id":ROLLUP,"rollup_type":"Optimistic","next_batch_id":"2",
            "pruned_through_batch_id":"0",
            "batches":[{"batch_id":"1","tx_count":1,"prev_state_root":"genesis_root",
                        "state_root":CLAIM,"reverted":False,"pre_batch_state":STATE}],
            "transactions":[{**TX,"batch_id":"1","reverted_pending":False,"execution_output":"ignored"}]}
    return collected,copy.deepcopy(rollup)


def proof_for(rollup, *, odd=True):
    key=rollup_row_key(ROLLUP)
    raw=json.dumps({"v":4,"value":rollup},ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    a=leaf_hash(key,raw)
    left=node_hash(leaf_hash("account/a",b"1"),leaf_hash("account/b",b"2"))
    if odd:
        root=node_hash(left,node_hash(a,a))
        proof={"key":key,"leaf_index":2,"leaf_count":3,
               "steps":[{"sibling":a.hex(),"sibling_is_left":False},
                        {"sibling":left.hex(),"sibling_is_left":True}]}
    else:
        root=a
        proof={"key":key,"leaf_index":0,"leaf_count":1,"steps":[]}
    root="0x"+root.hex()
    return root,{"key":key,"value_hex":"0x"+raw.hex(),"value_utf8":raw.decode(),"root":root,
                "committed_root":root,"height":HEIGHT,"tip_hash":TIP,"state_hash_scheme":SCHEME,"proof":proof}


def bind(c, obj, root, **kw):
    args=dict(collected=c,rollup_id=ROLLUP,batch_id="1",rules_fingerprint=PIN,
              raw_proof=json.dumps(obj).encode(),trusted_height=HEIGHT,trusted_tip_hash=TIP,
              trusted_root=root)
    args.update(kw)
    return bind_retained_replay(**args)


class AnchorTest(unittest.TestCase):
    @unittest.skipIf(nusa_client.blake3 is None, "install existing pinned native blake3 provider")
    def test_existing_digest_fallback_matches_native_large_rows(self):
        key=rollup_row_key(ROLLUP)
        for n in (1, 1024, 2049, 32768, 65536):
            value=(b"fixture-"*((n+7)//8))[:n]
            exact=leaf_hash(key,value)
            with patch.object(nusa_client,"blake3",None):
                self.assertEqual(leaf_hash(key,value),exact)

    def test_root_bound_odd_and_single_leaf(self):
        c,rollup=material()
        self.assertEqual(rollup_row_key(ROLLUP),"module/module-row-v4:rollups:rollups:rid%3A%C3%A9")
        for odd in (True,False):
            root,obj=proof_for(rollup,odd=odd)
            result=bind(c,obj,root)
            self.assertEqual(result.checkpoint_root,root)
            self.assertEqual(result.request_id,c.request_id)
            self.assertFalse(result.usable_for_challenge)

    def test_multiple_captures_same_checkpoint_are_non_authorizing(self):
        c, rollup = material()
        root, obj = proof_for(rollup)
        # Differently serialized envelopes can still carry the same
        # independently verified proof and exact canonical replay input.
        a = CapturedAnchor("operator-a", c, json.dumps(obj).encode())
        b = CapturedAnchor("operator-b", replace(c), json.dumps(obj, indent=2).encode())
        result = corroborate_retained_replays(captures=(a,b), rollup_id=ROLLUP,
            batch_id="1", rules_fingerprint=PIN, trusted_height=HEIGHT,
            trusted_tip_hash=TIP, trusted_root=root)
        self.assertEqual(result.capture_count, 2)
        self.assertEqual(result.request_id, c.request_id)
        self.assertEqual(result.checkpoint_root, root)
        self.assertFalse(result.independently_authenticated_sources)
        self.assertFalse(result.usable_for_challenge)

    def test_corroboration_requires_every_capture_and_unique_label(self):
        c, rollup = material()
        root, obj = proof_for(rollup)
        a = CapturedAnchor("operator-a", c, json.dumps(obj).encode())
        b = CapturedAnchor("operator-b", replace(c), a.raw_proof)
        different_tip = replace(b, collected=replace(c, tip_hash="0x"+"3"*64))
        different_input = replace(b, collected=replace(c, request=b"{}"))
        unavailable = replace(b, raw_proof=b"")
        bad_proof = copy.deepcopy(obj)
        bad_proof["proof"]["steps"][0]["sibling"] = "0"*64
        invalid_path = replace(b, raw_proof=json.dumps(bad_proof).encode())
        for captures in ((), (a,), (a,a), (a,replace(b,source_label=" bad")),
                         (a,different_tip), (a,different_input), (a,unavailable),
                         (a,invalid_path), (a,b)*5, [a,b]):
            with self.subTest(captures_count=len(captures)), self.assertRaises(ReplayProtocolError):
                corroborate_retained_replays(captures=captures, rollup_id=ROLLUP,
                    batch_id="1", rules_fingerprint=PIN, trusted_height=HEIGHT,
                    trusted_tip_hash=TIP, trusted_root=root)

    def test_untrusted_root_tip_height_and_schema_rejected(self):
        c,rollup=material();root,obj=proof_for(rollup)
        for kw in ({"trusted_root":"0x"+"2"*64},{"trusted_tip_hash":"0x"+"3"*64},
                   {"trusted_height":HEIGHT+1},{"trusted_height":True},{"rollup_id":"else"},
                   {"rules_fingerprint":"d"*64},{"raw_proof":b"{}"},
                   {"raw_proof":b'{"key":1,"key":2}'}):
            with self.subTest(kw=kw),self.assertRaises(ReplayProtocolError):
                bind(c,obj,root,**kw)
        for field,val in (("state_hash_scheme","legacy"),("height",str(HEIGHT)),
                          ("value_utf8","bad"),("committed_root","0x"+"3"*64)):
            bad=copy.deepcopy(obj);bad[field]=val
            with self.assertRaises(ReplayProtocolError): bind(c,bad,root)

    def test_shape_and_path_fail_closed(self):
        c,rollup=material();root,obj=proof_for(rollup)
        for mut in (lambda p:p.update(leaf_index=0),lambda p:p.update(leaf_count=True),
                    lambda p:p["steps"].pop(),
                    lambda p:p["steps"][0].update(sibling="0"*64),
                    lambda p:p["steps"][1].update(sibling_is_left=False)):
            bad=copy.deepcopy(obj);mut(bad["proof"])
            with self.assertRaises(ReplayProtocolError): bind(c,bad,root)

    def test_valid_inclusion_of_different_capture_rejected(self):
        for mutate in (lambda r:r["transactions"][0].update(value="2"),
                       lambda r:r["batches"][0]["pre_batch_state"]["balances"].update(alice="99"),
                       lambda r:r["batches"][0].update(state_root="c"*64),
                       lambda r:r["batches"][0].update(reverted=True),
                       lambda r:r["transactions"][0].update(reverted_pending=True),
                       lambda r:r["batches"].append(r["batches"][0]),
                       lambda r:r.update(pruned_through_batch_id="1")):
            c,rollup=material();mutate(rollup);root,obj=proof_for(rollup)
            with self.assertRaises(ReplayProtocolError): bind(c,obj,root)
        c,rollup=material();root,obj=proof_for(rollup)
        with self.assertRaises(ReplayProtocolError): bind(replace(c,usable_for_challenge=True),obj,root)

if __name__ == "__main__": unittest.main()
