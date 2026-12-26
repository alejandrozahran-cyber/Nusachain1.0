#!/usr/bin/env python3
"""Actual Rust worker/Python protocol integration; only explicit built helper."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'l3-ai' / 'src'))
from wasm_replay_protocol import ReplayProtocolError, prepare_replay_request, parse_replay_observation
from retained_replay_collector import collect_replay_pages
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'l3-ai' / 'tests'))
from test_retained_replay_collector import fixture
from wasm_replay_worker import run_offline_observation

WASM_42 = bytes.fromhex('0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b')
WASM_LOOP = bytes.fromhex('0061736d01000000010401600000030201000707010372756e00000a0901070003400c000b0b')
BINARY, PIN, RULES = None, None, None

class ActualReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if BINARY is None:
            raise unittest.SkipTest('Run explicitly with --worker compiled Rust helper')

    def tx(self, data, value='0'):
        return {'tx_hash':'fixture','from':'alice','to':'bob','value':value,'data':list(data),
                'execution_output':'untrusted reported output','fuel_consumed':0}

    def run_worker(self, txs, **changes):
        options=dict(executable=BINARY,expected_sha256=PIN,rules_fingerprint=RULES,
                     prev_root='genesis_root',pre_state={'balances':{'alice':'9'},'storage':{'é':'l2 unicode'}},txs=txs)
        options.update(changes)
        return run_offline_observation(**options)

    def test_actual_wasm_is_deterministic_and_reported_output_ignored(self):
        a=self.tx(WASM_42,'2'); b=dict(a,execution_output='fabricated result',fuel_consumed=999)
        left=self.run_worker([a]);right=self.run_worker([b]);
        self.assertEqual(left,right);self.assertEqual(left['worker_status'],'computed')
        self.assertGreater(left['fuel_consumed'],0);self.assertFalse(left['usable_for_challenge'])
        self.assertNotEqual(left['state_root'],self.run_worker([self.tx(b'hello','2')])['state_root'])

    def test_retained_capture_builds_exact_real_worker_request(self):
        collected = collect_replay_pages(iter(fixture()), rollup_id="rid", batch_id="1",
                                         rules_fingerprint=RULES)
        # The CI/local caller explicitly pins this disposable built binary.
        # Use its real stdin entry point with the collector's exact bytes.
        reply = subprocess.run([str(BINARY)], input=collected.request, capture_output=True,
                               timeout=15, check=True)
        result = parse_replay_observation(reply.stdout, request_id=collected.request_id,
                                          rules_fingerprint=RULES, expected_tx_count=2)
        expected = self.run_worker([
            dict(self.tx(WASM_42, "1"), tx_hash="hash1"),
            dict(self.tx(b"", "1"), tx_hash="hash2"),
        ], pre_state={"balances":{"alice":"10","bob":"0"}, "storage":{"x":"","é":"value"}})
        self.assertEqual(result, expected)
        self.assertEqual(result["worker_status"], "computed")
        self.assertFalse(collected.usable_for_challenge)
        self.assertFalse(result["usable_for_challenge"])

    def test_trap_and_invalid_balance_are_unavailable_not_fraud(self):
        for tx in (self.tx(WASM_LOOP),self.tx(WASM_42,'10')):
            out=self.run_worker([tx]);self.assertEqual(out['worker_status'],'unavailable');self.assertFalse(out['usable_for_challenge'])

    def test_pins_and_noncanonical_input_fail_closed(self):
        with self.assertRaises(ReplayProtocolError): self.run_worker([self.tx(WASM_42)],expected_sha256='0'*64)
        with self.assertRaises(ReplayProtocolError): self.run_worker([self.tx(WASM_42)],rules_fingerprint='0'*64)
        _,raw=prepare_replay_request(RULES,'genesis_root',{'balances':{'alice':'9'},'storage':{}},[self.tx(WASM_42)])
        result=subprocess.run([str(BINARY)],input=raw+b'\n',capture_output=True,timeout=10)
        self.assertNotEqual(result.returncode,0);self.assertEqual(result.stdout,b'')

    def test_symlink_and_writable_executable_rejected(self):
        with tempfile.TemporaryDirectory(prefix='zarax-worker-fixture-') as tmp:
            link=Path(tmp)/'worker-link';link.symlink_to(BINARY)
            with self.assertRaises(ReplayProtocolError): self.run_worker([self.tx(WASM_42)],executable=link)
            fixture=Path(tmp)/'writable';fixture.write_bytes(b'not an executable');fixture.chmod(0o777)
            with self.assertRaises(ReplayProtocolError): self.run_worker([self.tx(WASM_42)],executable=fixture,expected_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest())

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--worker',required=True,type=Path);args=parser.parse_args()
    BINARY=args.worker.resolve(strict=True)
    with BINARY.open('rb') as f: PIN=hashlib.file_digest(f,'sha256').hexdigest()
    RULES=subprocess.check_output([str(BINARY),'--rules-fingerprint'],text=True,timeout=10).strip()
    unittest.main(argv=[__file__])
