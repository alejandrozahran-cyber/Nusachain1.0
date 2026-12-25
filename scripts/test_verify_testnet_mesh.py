import copy
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from scripts import verify_testnet_mesh as mesh

VALIDATORS = [f"nusa1test{i}" for i in range(10)]
ENTRIES = [{"validator": v, "url": f"http://127.0.0.1:{19000+i}"} for i, v in enumerate(VALIDATORS)]


def observations(i=0, height=100):
    chain = {"jsonrpc": "2.0", "id": 1, "result": hex(mesh.TESTNET_CHAIN_ID)}
    status = {"validator": VALIDATORS[i], "is_validator": True, "height": height,
              "tip_hash": f"block-{height}", "tip_error": None, "module_state_hash": f"root-{height}",
              "config_hash": "config", "genesis_hash": "genesis", "node_id": f"node-{i}",
              "active_validators": VALIDATORS, "peers_connected": 9}
    roots = {"height": height, "tip_hash": status["tip_hash"], "merkle_root": status["module_state_hash"],
             "merkle_root_committed": True, "stored_module_state_hash": status["module_state_hash"],
             "module_state_hash": status["module_state_hash"]}
    return chain, status, roots, copy.deepcopy(status)


def samples(height=100):
    return [mesh.extract_sample(ENTRIES[i], *observations(i, height)) for i in range(10)]


class MeshTest(unittest.TestCase):
    def test_manifest_requires_ten_unique_secure_origins(self):
        self.assertEqual(len(mesh.load_manifest(ENTRIES)), 10)
        for invalid in (ENTRIES[:-1], ENTRIES[:-1] + [ENTRIES[0]],
                        ENTRIES[:-1] + [{"validator": VALIDATORS[-1], "url": ENTRIES[0]["url"]}],
                        ENTRIES[:-1] + [{"validator": VALIDATORS[-1], "url": "http://remote.example"}],
                        ENTRIES[:-1] + [{"validator": VALIDATORS[-1], "url": "https://user:secret@remote.example"}]):
            with self.assertRaises(mesh.ProbeError):
                mesh.load_manifest(invalid)

    def test_normal_sample_and_wrong_network(self):
        chain, before, roots, after = observations()
        self.assertEqual(mesh.extract_sample(ENTRIES[0], chain, before, roots, after)["height"], 100)
        chain["result"] = hex(1_313_376_900)
        with self.assertRaisesRegex(mesh.ProbeError, "testnet"):
            mesh.extract_sample(ENTRIES[0], chain, before, roots, after)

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
        self.assertEqual(mesh.assess(data, set(VALIDATORS), {})["root"], "root-100")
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
            result = mesh.run(entries, 3, 20, 1, 1)
        self.assertEqual([v["height"] for v in result], [100, 101, 102])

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
            self.assertEqual(mesh.sample(entry, 2)["root"], "root-100")
            self.assertEqual(requests, [("POST", "/", "eth_chainId"), ("GET", "/p2p/status"),
                                       ("GET", "/module/state-hash"), ("GET", "/p2p/status")])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
