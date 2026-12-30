import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("./nusa-wallet.mjs", import.meta.url));
const fixtures = [
  ["https://fixture-user:fixture-password@example.invalid/private-token?key=fixture-query#fixture-fragment", "https://example.invalid"],
  ["http://[::1]:8545/private-token", "http://[::1]:8545"],
  ["https://user%3Afixture-user:fixture-password@example.invalid:8443/private-token", "https://example.invalid:8443"],
  ["invalid/private-token\nnot-a-url", "configured node"],
  ["file:///private-token", "configured node"],
  [undefined, "http://127.0.0.1:8545"],
];
test("CLI help never echoes configured RPC credentials or private URL components", () => {
  for (const [url, origin] of fixtures) {
    for (const args of [[], ["--help"], ["latest", "--help"], ["create", "--help"]]) {
      const env = { PATH: process.env.PATH };
      if (url !== undefined) env.NUSA_RPC_URL = url;
      const result = spawnSync(process.execPath, [cli, ...args], { env, encoding: "utf8", timeout: 5000 });
      assert.equal(result.status, 0);
      assert.equal(result.stderr, "");
      assert.ok(result.stdout.includes(`Node RPC origin: ${origin} (env NUSA_RPC_URL)`));
      for (const secret of ["fixture-user", "fixture-password", "private-token", "fixture-query", "fixture-fragment", "not-a-url"]) {
        assert.ok(!result.stdout.includes(secret));
      }
    }
  }
});
