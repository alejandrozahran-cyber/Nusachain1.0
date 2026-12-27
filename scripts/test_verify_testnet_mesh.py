import copy
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from scripts import verify_testnet_mesh as mesh

def fixture_address(i):
    prefix = [ord(c) >> 5 for c in "nusa"] + [0] + [ord(c) & 31 for c in "nusa"]
    payload = [i] * 32
    checksum = mesh.bech32_polymod(prefix + payload + [0] * 6) ^ 1
    values = payload + [(checksum >> (5 * (5 - j))) & 31 for j in range(6)]
    return "nusa1" + "".join(mesh.BECH32_ALPHABET[v] for v in values)


VALIDATORS = [fixture_address(i) for i in range(10)]
CONFIG = "0x" + "11" * 32
GENESIS = "0x" + "22" * 32
ENTRIES = [{"validator": v, "url": f"http://127.0.0.1:{19000+i}", "api_key_env": f"PROBE_KEY_{i}"} for i, v in enumerate(VALIDATORS)]


def observations(i=0, height=100):
    chain = {"jsonrpc": "2.0", "id": 1, "result": hex(mesh.TESTNET_CHAIN_ID)}
    status = {"validator": VALIDATORS[i], "is_validator": True, "height": height,
              "tip_hash": f"0x{height:064x}", "tip_error": None, "module_state_hash": f"0x{height + 10000:064x}",
              "config_hash": CONFIG, "genesis_hash": GENESIS, "node_id": f"node-{i}", "epoch_error": None,
              "active_validators": VALIDATORS, "peers_connected": 9}
    roots = {"height": height, "tip_hash": status["tip_hash"], "merkle_root": status["module_state_hash"],
             "merkle_root_committed": True, "state_hash_scheme": mesh.STATE_HASH_SCHEME, "stored_module_state_hash": status["module_state_hash"],
             "module_state_hash": status["module_state_hash"]}
    return chain, status, roots, copy.deepcopy(status)


def samples(height=100):
    return [mesh.extract_sample(ENTRIES[i], *observations(i, height)) for i in range(10)]


class MeshTest(unittest.TestCase):
    def test_manifest_requires_ten_unique_secure_origins(self):
        self.assertEqual(len(mesh.load_manifest(ENTRIES)), 10)
        bad_address = copy.deepcopy(ENTRIES)
        bad_address[0]["validator"] = VALIDATORS[0][:-1] + ("q" if VALIDATORS[0][-1] != "q" else "p")
        duplicate_key = copy.deepcopy(ENTRIES)
        duplicate_key[1]["api_key_env"] = duplicate_key[0]["api_key_env"]
        for invalid in (bad_address, duplicate_key):
            with self.assertRaises(mesh.ProbeError):
                mesh.load_manifest(invalid)
        for invalid in (ENTRIES[:-1], ENTRIES[:-1] + [ENTRIES[0]],
                        ENTRIES[:-1] + [{"validator": VALIDATORS[-1], "url": ENTRIES[0]["url"]}],
                        ENTRIES[:-1] + [{"validator": VALIDATORS[-1], "url": "http://remote.example"}],
                        ENTRIES[:-1] + [{"validator": VALIDATORS[-1], "url": "https://user:secret@remote.example"}]):
            with self.assertRaises(mesh.ProbeError):
                mesh.load_manifest(invalid)

    def test_manifest_refuses_ambiguous_origins_before_credentials(self):
        # These never contact any endpoint or read credentials.
        for url in ("https://validator.example:0", "https://validator.example:65536",
                    "https://validator.example:notaport", "https://validator.example:",
                    " https://validator.example", "https://val\tidator.example",
                    "https://validator.example.", "https://validator.example%00",
                    "https://validator\\.example", "https://bücher.example",
                    "https://127.000.000.001", "https://[::1%25eth0]",
                    "https://[::1]junk", "https://-invalid.example"):
            bad = copy.deepcopy(ENTRIES)
            bad[0]["url"] = url
            with self.subTest(url=url), self.assertRaises(mesh.ProbeError):
                mesh.load_manifest(bad)

    def test_manifest_canonicalizes_origin_and_rejects_endpoint_aliases(self):
        entries = copy.deepcopy(ENTRIES)
        entries[0]["url"] = "https://VALIDATOR.example:0443/"
        entries[1]["url"] = "https://validator2.example:8443/"
        normalized = mesh.load_manifest(entries)
        self.assertEqual(normalized[0]["url"], "https://validator.example")
        self.assertEqual(normalized[1]["url"], "https://validator2.example:8443")
        entries[1]["url"] = "https://validator.example/"
        with self.assertRaisesRegex(mesh.ProbeError, "duplicate RPC endpoint"):
            mesh.load_manifest(entries)
        entries[0]["url"] = "https://[2001:db8:0:0:0:0:0:1]:443"
        entries[1]["url"] = "https://[2001:db8::1]"
        with self.assertRaisesRegex(mesh.ProbeError, "duplicate RPC endpoint"):
            mesh.load_manifest(entries)

    def test_normal_sample_and_wrong_network(self):
        chain, before, roots, after = observations()
        self.assertEqual(mesh.extract_sample(ENTRIES[0], chain, before, roots, after)["height"], 100)
        chain["result"] = hex(1_313_376_900)
        with self.assertRaisesRegex(mesh.ProbeError, "testnet"):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)

    def test_noncanonical_commitments_scheme_and_rpc_id_rejected(self):
        for field, value in (("tip_hash", "block"), ("merkle_root", "root"),
                             ("state_hash_scheme", "unknown"), ("state_hash_scheme", None)):
            chain, before, roots, after = observations()
            roots[field] = value
            with self.assertRaises(mesh.ProbeError):
                mesh.extract_sample(ENTRIES[0], chain, before, roots, after)
        for key, value in (("jsonrpc", "1.0"), ("id", True), ("id", 2)):
            chain, before, roots, after = observations()
            chain[key] = value
            with self.assertRaisesRegex(mesh.ProbeError, "response does not match"):
                mesh.extract_sample(ENTRIES[0], chain, before, roots, after)
        chain, _, _, _ = observations()
        chain["id"] = 2
        with patch.object(mesh, "fetch", return_value=chain) as fetch:
            with self.assertRaisesRegex(mesh.ProbeError, "response does not match"):
                mesh.sample(ENTRIES[0], 1)
            self.assertEqual(fetch.call_count, 1)
        chain, before, roots, after = observations()
        before["active_validators"] = after["active_validators"] = VALIDATORS + ["bad"]
        with self.assertRaisesRegex(mesh.ProbeError, "active validator set"):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)

    def test_strict_json_and_numeric_bounds(self):
        for raw in (b'{"a":1,"a":2}', b'{"nested":{"a":1,"a":2}}',
                    b'{"a":NaN}', b'{"a":Infinity}', b'{"a":1e999}', b'{'):
            with self.assertRaises(mesh.ProbeError):
                mesh.strict_json(raw)
        for v in (True, 1.0, "01", "+1", " 1", "1_0", str(2**128), 2**128, -1):
            with self.assertRaises(mesh.ProbeError):
                mesh.number(v, "fixture")
        self.assertEqual(mesh.number(str(2**128-1), "fixture"), 2**128-1)
        self.assertEqual(mesh.number(0, "fixture"), 0)
        with self.assertRaises(mesh.ProbeError):
            mesh.load_manifest(ENTRIES * 13)

    def test_uncommitted_state_and_wrong_identity_rejected(self):
        for key, value in (("stored_module_state_hash", "bad"), ("merkle_root_committed", False)):
            chain, before, roots, after = observations()
            roots[key] = value
            with self.assertRaisesRegex(mesh.ProbeError, "finalized"):
                mesh.extract_sample(ENTRIES[0], chain, before, roots, after)
        chain, before, roots, after = observations()
        before["validator"] = VALIDATORS[1]
        with self.assertRaisesRegex(mesh.ProbeError, "expected active"):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)

    def test_tip_change_retried_and_corrupt_node_failed(self):
        chain, before, roots, after = observations()
        after["height"] += 1
        with self.assertRaises(mesh.RetrySample):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)
        chain, before, roots, after = observations()
        after["tip_error"] = "bad row"
        with self.assertRaisesRegex(mesh.ProbeError, "tip error"):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)

    def test_mesh_commitment_conflict_is_fatal_even_with_lag(self):
        data = samples()
        self.assertEqual(mesh.assess(data, set(VALIDATORS), {})["root"], f"0x{10100:064x}")
        lag = mesh.extract_sample(ENTRIES[-1], *observations(9, 99))
        data[-1] = lag
        with self.assertRaises(mesh.RetrySample):
            mesh.assess(data, set(VALIDATORS), {})
        data[1]["root"] = "conflict"
        with self.assertRaisesRegex(mesh.ProbeError, "conflicting finalized"):
            mesh.assess(data, set(VALIDATORS), {})

    def test_duplicate_node_config_and_active_set_rejected(self):
        for field, value in (("node_id", "node-0"), ("config_hash", "other"),
                             ("genesis_hash", "other"), ("active_validators", VALIDATORS[:-1])):
            data = samples()
            data[1][field] = value
            with self.assertRaises(mesh.ProbeError):
                mesh.assess(data, set(VALIDATORS), {})

    def test_historical_conflicting_commitment_rejected(self):
        seen = {}
        mesh.assess(samples(), set(VALIDATORS), seen)
        conflicting = samples()
        for s in conflicting:
            s["root"] = "new-root-at-old-height"
        with self.assertRaisesRegex(mesh.ProbeError, "conflicting finalized"):
            mesh.assess(conflicting, set(VALIDATORS), seen)

    def test_run_requires_three_distinct_heights(self):
        entries = mesh.load_manifest(ENTRIES)
        by_validator = {v: i for i, v in enumerate(VALIDATORS)}
        heights = iter([100, 100, 101, 102])
        height = [100]
        def fake_sample(entry, _timeout):
            return mesh.extract_sample(entry, *observations(by_validator[entry["validator"]], height[0]))
        def advance(_interval):
            height[0] = next(heights)
        with patch.object(mesh, "sample", side_effect=fake_sample), patch.object(mesh.time, "sleep", side_effect=advance):
            result = mesh.run(entries, 3, 20, 1, 1, CONFIG, GENESIS)
        self.assertEqual([v["height"] for v in result], [100, 101, 102])

    def test_full_duration_soak_keeps_checking_after_minimum_matches(self):
        entries = mesh.load_manifest(ENTRIES)
        by_validator = {v: i for i, v in enumerate(VALIDATORS)}
        clock = [0]
        def fake_sample(entry, _timeout):
            return mesh.extract_sample(entry, *observations(
                by_validator[entry["validator"]], 100 + int(clock[0]) // 2))
        def advance(seconds):
            clock[0] += seconds
        with patch.object(mesh, "sample", side_effect=fake_sample), \
             patch.object(mesh.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(mesh.time, "sleep", side_effect=advance):
            result = mesh.run(entries, 3, 12, 1, 1, CONFIG, GENESIS, soak_max_gap=3)
        self.assertEqual(clock[0], 12)
        self.assertEqual([v["height"] for v in result], [100, 101, 102, 103, 104, 105])

    def test_soak_stall_after_minimum_matches_fails(self):
        entries = mesh.load_manifest(ENTRIES)
        by_validator = {v: i for i, v in enumerate(VALIDATORS)}
        clock = [0]
        def fake_sample(entry, _timeout):
            return mesh.extract_sample(entry, *observations(
                by_validator[entry["validator"]], 100 + min(int(clock[0]), 2)))
        with patch.object(mesh, "sample", side_effect=fake_sample), \
             patch.object(mesh.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(mesh.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
            with self.assertRaisesRegex(mesh.ProbeError, "without a new matching"):
                mesh.run(entries, 3, 12, 1, 1, CONFIG, GENESIS, soak_max_gap=3)

    def test_soak_late_new_match_does_not_erase_an_expired_gap(self):
        entries = mesh.load_manifest(ENTRIES)
        by_validator = {v: i for i, v in enumerate(VALIDATORS)}
        clock = [0]
        # All validators move together, but the observer is unable to
        # collect another coherent sample within the required gap.
        def fake_sample(entry, _timeout):
            return mesh.extract_sample(entry, *observations(
                by_validator[entry["validator"]], 100 + int(clock[0])))
        with patch.object(mesh, "sample", side_effect=fake_sample), \
             patch.object(mesh.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(mesh.time, "sleep", side_effect=lambda _seconds: clock.__setitem__(0, clock[0] + 4)):
            with self.assertRaisesRegex(mesh.ProbeError, "without a new matching"):
                mesh.run(entries, 3, 12, 1, 1, CONFIG, GENESIS, soak_max_gap=3)

    def test_soak_gap_covers_partial_retry_and_rejects_invalid_bounds(self):
        entries = mesh.load_manifest(ENTRIES)
        clock = [0]
        with patch.object(mesh, "sample", side_effect=mesh.RetrySample("tip moved")), \
             patch.object(mesh.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(mesh.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
            with self.assertRaisesRegex(mesh.ProbeError, "without a new matching"):
                mesh.run(entries, 3, 12, 1, 1, CONFIG, GENESIS, soak_max_gap=3)
        for gap in (0, 1, 12, 13):
            with self.assertRaisesRegex(mesh.ProbeError, "soak requires"):
                mesh.run(entries, 3, 12, 1, 1, CONFIG, GENESIS, soak_max_gap=gap)

    def test_wrong_expected_identity_and_node_regression(self):
        entries = mesh.load_manifest(ENTRIES)
        by_validator = {v: i for i, v in enumerate(VALIDATORS)}
        def fake_sample(entry, _timeout):
            return mesh.extract_sample(entry, *observations(by_validator[entry["validator"]]))
        with patch.object(mesh, "sample", side_effect=fake_sample):
            with self.assertRaisesRegex(mesh.ProbeError, "supplied testnet identity"):
                mesh.run(entries, 3, 20, 1, 1, "0x" + "33" * 32, GENESIS)
        first = True
        def advancing_sample(entry, _timeout):
            index = by_validator[entry["validator"]]
            height = 100 if first or index != 0 else 99
            return mesh.extract_sample(entry, *observations(index, height))
        def advance(_seconds):
            nonlocal first
            first = False
        with patch.object(mesh, "sample", side_effect=advancing_sample), patch.object(mesh.time, "sleep", side_effect=advance):
            with self.assertRaisesRegex(mesh.ProbeError, "tip regressed"):
                mesh.run(entries, 3, 20, 1, 1, CONFIG, GENESIS)

    def test_epoch_error_and_duplicate_credentials(self):
        chain, before, roots, after = observations()
        after["epoch_error"] = "not committed"
        with self.assertRaisesRegex(mesh.ProbeError, "epoch error"):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)
        entries = mesh.load_manifest(ENTRIES)
        with patch.dict(mesh.os.environ, {e["api_key_env"]: "same-synthetic-key" for e in entries}):
            with self.assertRaisesRegex(mesh.ProbeError, "distinct"):
                mesh.validate_credentials(entries)

    def test_partial_retry_cannot_hide_conflict(self):
        entries = mesh.load_manifest(ENTRIES)
        by_validator = {v: i for i, v in enumerate(VALIDATORS)}
        def fake_sample(entry, _timeout):
            index = by_validator[entry["validator"]]
            if index == 2:
                raise mesh.RetrySample("tip moved")
            sample = mesh.extract_sample(entry, *observations(index))
            if index == 1:
                sample["root"] = "conflicting-root"
            return sample
        with patch.object(mesh, "sample", side_effect=fake_sample):
            with self.assertRaisesRegex(mesh.ProbeError, "conflicting finalized"):
                mesh.run(entries, 3, 20, 1, 1, CONFIG, GENESIS)

    def test_live_loopback_http_read_only_probe(self):
        requests = []
        chain, status, roots, _ = observations()
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def reply(self, body):
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append(("POST", self.path, body["method"]))
                self.reply(chain)
            def do_GET(self):
                requests.append(("GET", self.path))
                self.reply(status if self.path == "/p2p/status" else roots)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            entry = {"validator": VALIDATORS[0], "url": f"http://127.0.0.1:{server.server_port}", "api_key_env": None}
            # Explicitly ignore inherited proxy settings; the validator
            # origin must be contacted directly even if a proxy is configured.
            with patch.dict(mesh.os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": ""}):
                self.assertEqual(mesh.sample(entry, 2)["root"], f"0x{10100:064x}")
            self.assertEqual(requests, [("POST", "/", "eth_chainId"), ("GET", "/p2p/status"),
                                       ("GET", "/module/state-hash"), ("GET", "/p2p/status")])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
