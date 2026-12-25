#!/usr/bin/env python3
"""Unit tests for scripts/verify_compose_static.py (batch 62).

Run: python3 -m unittest scripts.test_verify_compose_static -v
Stdlib only; the PyYAML cross-check is skipped when PyYAML is not
installed (CI), and runs where it is available (dev VM).
"""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import verify_compose_static as vcs  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


class ParserTest(unittest.TestCase):
    def test_maps_lists_flow_and_block_scalars(self):
        doc = vcs.parse_yaml(
            "services:\n"
            "  node:\n"
            "    ports: [\"127.0.0.1:8545:8545\", \"30303:30303\"]\n"
            "    environment:\n"
            "      RPC_API_KEY: \"${RPC_API_KEY:?required}\"\n"
            "      DRY_RUN: \"true\"\n"
            "    command: >-\n"
            "      --health-cmd \"pg_isready\"\n"
            "      --health-interval 5s\n"
            "    steps:\n"
            "      - uses: actions/checkout@abc # v4\n"
            "        with:\n"
            "          persist-credentials: false\n"
            "      - run: echo hi\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
        )
        node = doc["services"]["node"]
        self.assertEqual(node["ports"][0], "127.0.0.1:8545:8545")
        self.assertEqual(node["environment"]["DRY_RUN"], "true")
        self.assertIn("pg_isready", node["command"])
        self.assertEqual(node["steps"][0]["with"]["persist-credentials"], False)
        self.assertEqual(doc["on"]["push"]["branches"], ["main"])

    def test_repo_yaml_matches_pyyaml_when_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed (expected in CI)")
        for rel in vcs.YAML_FILES:
            text = (ROOT / rel).read_text()
            mine = vcs.parse_yaml(text)
            theirs = yaml.safe_load(text)
            # YAML 1.1 turns the `on:` key into True; normalize.
            if isinstance(theirs, dict) and True in theirs:
                theirs["on"] = theirs.pop(True)
            self.assertEqual(mine, theirs, rel)

    def test_block_scalar_preserves_shell_literals(self):
        doc = vcs.parse_yaml(
            "steps:\n"
            "  - run: |\n"
            "      if true; then\n"
            "        # comment within shell script\n"
            "        echo 'a # b'\n"
            "      fi\n"
            "  - run: >-\n"
            "      echo hello\n"
            "      world\n"
        )
        self.assertEqual(doc["steps"][0]["run"],
                         "if true; then\n  # comment within shell script\n  echo 'a # b'\nfi\n")
        self.assertEqual(doc["steps"][1]["run"], "echo hello world")

    def test_anchor_rejected_loudly(self):
        with self.assertRaises(vcs.YamlError):
            vcs.parse_yaml("a: &x 1\nb: *x\n")


class DockerignoreTest(unittest.TestCase):
    def test_patterns_and_negation(self):
        patterns = [".env", ".env.*", "!.env.example", "**/target", "data"]
        self.assertTrue(vcs.dockerignored(patterns, ".env"))
        self.assertTrue(vcs.dockerignored(patterns, ".env.local"))
        self.assertFalse(vcs.dockerignored(patterns, ".env.example"))
        self.assertTrue(vcs.dockerignored(patterns, "l2-vm/target/debug/x"))
        self.assertTrue(vcs.dockerignored(patterns, "data/state.json"))
        self.assertFalse(vcs.dockerignored(patterns, "src/main.rs"))


class ImagePinTest(unittest.TestCase):
    def test_pins(self):
        self.assertFalse(vcs.image_pinned("grafana/grafana:latest"))
        self.assertFalse(vcs.image_pinned("grafana/grafana"))
        self.assertTrue(vcs.image_pinned("grafana/grafana:13.4.0"))
        self.assertTrue(vcs.image_pinned("postgres:15-alpine"))
        self.assertTrue(vcs.image_pinned("x/y@sha256:abc"))


def compose_errors(services_yaml):
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        parsed = vcs.parse_yaml("services:\n" + services_yaml)
        rep = vcs.Report()
        vcs.check_compose(rep, root, "fixture-compose.yml", parsed)
        return rep.errors


class ComposeCheckTest(unittest.TestCase):
    def test_public_sensitive_port_rejected(self):
        errors = compose_errors(
            "  node:\n    image: x/node:1\n    ports: [\"8545:8545\"]\n")
        self.assertTrue(any("127.0.0.1" in e for e in errors), errors)

    def test_p2p_public_and_loopback_rpc_ok(self):
        errors = compose_errors(
            "  node:\n    image: x/node:1\n"
            "    ports: [\"127.0.0.1:8545:8545\", \"30303:30303\"]\n")
        self.assertEqual(errors, [])

    def test_literal_and_empty_default_secrets_rejected(self):
        for value in ('"hunter2"', '"${RPC_API_KEY:-}"'):
            errors = compose_errors(
                "  node:\n    image: x/node:1\n    environment:\n"
                f"      RPC_API_KEY: {value}\n")
            self.assertTrue(any("RPC_API_KEY" in e for e in errors), errors)

    def test_required_secret_ok(self):
        errors = compose_errors(
            "  node:\n    image: x/node:1\n    environment:\n"
            "      RPC_API_KEY: \"${RPC_API_KEY:?required}\"\n")
        self.assertEqual(errors, [])

    def test_latest_image_and_unknown_depends_rejected(self):
        errors = compose_errors(
            "  node:\n    image: x/node:latest\n    depends_on: [ghost]\n")
        self.assertTrue(any("unpinned" in e for e in errors), errors)
        self.assertTrue(any("ghost" in e for e in errors), errors)

    def test_healthcheck_binary_must_exist_in_image(self):
        errors = compose_errors(
            "  node:\n    image: prom/prometheus:v3.17.0\n"
            "    healthcheck:\n"
            "      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:9090/-/healthy\"]\n")
        self.assertTrue(any("curl" in e for e in errors), errors)
        errors = compose_errors(
            "  node:\n    image: prom/prometheus:v3.17.0\n"
            "    healthcheck:\n"
            "      test: [\"CMD\", \"wget\", \"-qO-\", \"http://localhost:9090/-/healthy\"]\n")
        self.assertEqual(errors, [])

    def test_env_url_host_must_be_service(self):
        errors = compose_errors(
            "  node:\n    image: x/node:1\n    environment:\n"
            "      GO_EVENT_URL: \"http://no-such-service:8081\"\n")
        self.assertTrue(any("no-such-service" in e for e in errors), errors)


class RealRepoTest(unittest.TestCase):
    def test_repo_passes(self):
        rep = vcs.verify(ROOT)
        self.assertEqual(rep.errors, [])


if __name__ == "__main__":
    unittest.main()
