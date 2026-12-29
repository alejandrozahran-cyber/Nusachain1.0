"""Pure protocol fixtures only: no worker, no execution, no challenge."""
import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from wasm_replay_protocol import (PROTOCOL, ReplayProtocolError, prepare_replay_request,
                                  parse_replay_observation, MAX_REPLAY_RESPONSE_BYTES)


class ReplayProtocolTests(unittest.TestCase):
    def setUp(self):
        self.fp="a"*64
        self.state={"balances":{"alice":"10"},"storage":{"k":"é"}}
        self.txs=[{"tx_hash":"tx1","from":"alice","to":"bob","value":"1",
                   "data":[0,97,115,109],"execution_output":"forged","fuel_consumed":999}]
        self.request_id,self.raw=prepare_replay_request(self.fp,"genesis_root",self.state,self.txs)

    def test_only_raw_inputs_not_reported_execution_metadata_are_bound(self):
        data=json.loads(self.raw)
        self.assertEqual(base64.b64decode(data["transactions"][0]["data_b64"]),b"\x00asm")
        self.assertNotIn(b"forged",self.raw)
        self.assertNotIn(b"fuel_consumed",self.raw)
        self.txs[0]["execution_output"]="different"
        self.txs[0]["fuel_consumed"]=0
        self.assertEqual(prepare_replay_request(self.fp,"genesis_root",self.state,self.txs),(self.request_id,self.raw))
        self.txs[0]["data"].append(1)
        self.assertNotEqual(prepare_replay_request(self.fp,"genesis_root",self.state,self.txs)[0],self.request_id)

    def _response(self,**overrides):
        r={"protocol":PROTOCOL,"request_id":self.request_id,"rules_fingerprint":self.fp,
           "status":"computed","state_root":"b"*64,"tx_count":1,"fuel_consumed":10}
        r.update(overrides)
        return json.dumps(r).encode()

    def test_matching_computed_and_error_responses_remain_non_authorizing(self):
        observed=parse_replay_observation(self._response(),request_id=self.request_id,
                                         rules_fingerprint=self.fp,expected_tx_count=1)
        self.assertFalse(observed["usable_for_challenge"])
        self.assertEqual(observed["status"],"untrusted_worker_observation")
        error={"protocol":PROTOCOL,"request_id":self.request_id,"rules_fingerprint":self.fp,
               "status":"deterministic_error","error_code":"fuel_exhausted","failed_tx_index":0}
        r=parse_replay_observation(json.dumps(error).encode(),request_id=self.request_id,
                                  rules_fingerprint=self.fp,expected_tx_count=1)
        self.assertFalse(r["usable_for_challenge"])

    def test_worker_response_is_strict_utf8_not_auto_detected(self):
        fixture = self._response().decode("utf-8")
        for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be",
                         "utf-32", "utf-32-le", "utf-32-be"):
            with self.subTest(encoding=encoding):
                with self.assertRaises(ReplayProtocolError):
                    parse_replay_observation(fixture.encode(encoding), request_id=self.request_id,
                                             rules_fingerprint=self.fp, expected_tx_count=1)
        result = parse_replay_observation(fixture.encode("utf-8") + b"\n",
                                         request_id=self.request_id, rules_fingerprint=self.fp,
                                         expected_tx_count=1)
        self.assertFalse(result["usable_for_challenge"])

    def test_malformed_wrong_version_correlation_and_budget_fail_closed(self):
        for raw in (self._response(rules_fingerprint="c"*64),self._response(request_id="c"*64),
                    self._response(protocol="other"),self._response(tx_count=2),
                    self._response(fuel_consumed=1000001),self._response(state_root="z"*64),
                    self._response(extra="arbitrary data"),b"x"*(MAX_REPLAY_RESPONSE_BYTES+1),
                    b'{"status":"computed","status":"unavailable"}'):
            with self.assertRaises(ReplayProtocolError):
                parse_replay_observation(raw,request_id=self.request_id,rules_fingerprint=self.fp,expected_tx_count=1)
        for tx in ({**self.txs[0],"data":[256]}, {**self.txs[0],"value":-1},
                   {**self.txs[0],"data":[0]*(256*1024+1)}):
            with self.assertRaises(ReplayProtocolError):
                prepare_replay_request(self.fp,"genesis_root",self.state,[tx])
