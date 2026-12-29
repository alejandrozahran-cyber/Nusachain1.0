// Disposable external process + ML-DSA fixture; no real key or node.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { invokeExternalMldsa44 } from "./pq-external.mjs";

if (process.platform !== "win32") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "zarax-external-pq-"));
  const marker = "DISPOSABLE_EXTERNAL_SIGNER_MARKER";
  const hidden = ["NUSA_PRIVKEY", "NUSA_MNEMONIC", "NUSA_MNEMONIC_PASSPHRASE",
    "NUSA_WALLET_PASSWORD", "NUSA_KEYFILE", "RPC_API_KEY"];
  const envKeys = [...hidden, "ZARAX_DISPOSABLE_PQ_ENV"];
  const before = new Map(envKeys.map(k => [k, process.env[k]]));
  try {
    for (const k of envKeys) process.env[k] = marker;
    const child = path.join(dir, "signer.mjs");
    fs.writeFileSync(child, `
import crypto from "node:crypto";
import fs from "node:fs";
const marker = ${JSON.stringify(marker)};
const hidden = ${JSON.stringify(hidden)};
const mode = process.argv[2];
if (mode === "fail") { console.error(marker); console.log(marker); process.exit(7); }
if (mode === "oversize") { process.stdout.write("x".repeat(32768)); }
else if (mode === "stderr-oversize") { process.stderr.write("x".repeat(32768)); }
else if (mode === "delay") { setTimeout(() => {}, 2000); }
else if (mode === "short") { process.stdout.write("11"); }
else if (mode === "long") { process.stdout.write("11".repeat(2421)); }
else if (mode === "nonhex") { process.stdout.write("zz".repeat(2420)); }
else if (mode === "multiline") { process.stdout.write("11".repeat(2420) + "\\n" + marker); }
else if (mode === "sign") {
  if (hidden.some(key => process.env[key] !== undefined) ||
      process.env.ZARAX_DISPOSABLE_PQ_ENV !== marker) process.exit(9);
  const input = fs.readFileSync(0, "utf8");
  if (!/^[0-9a-f]+\\n$/.test(input)) process.exit(10);
  // Public, deterministic synthetic seed. Never an operator key.
  const privateKey = crypto.createPrivateKey({key:Buffer.from(
    "3034020100300b060960864801650304031104228020" + "82".repeat(32), "hex"),
    format:"der",type:"pkcs8"});
  const signature = crypto.sign(null, Buffer.from(input.trim(),"hex"), privateKey);
  process.stdout.write("0x" + signature.toString("hex").toUpperCase() + "\\n");
}
`, {mode: 0o600});
    const quote = s => "'" + s.replaceAll("'", "'\\''") + "'";
    const command = mode => "exec " + quote(process.execPath) + " " + quote(child) + " " + mode;
    const message = Buffer.from("actual external fixture ML-DSA-44 input");
    const valid = invokeExternalMldsa44(command("sign"), message);
    const fixtureKey = crypto.createPrivateKey({key: Buffer.from(
      "3034020100300b060960864801650304031104228020" + "82".repeat(32), "hex"),
      format:"der", type:"pkcs8"});
    const publicKey = crypto.createPublicKey(fixtureKey);
    assert.equal(valid.length, 2420);
    assert.equal(crypto.verify(null, message, publicKey, valid), true);
    assert.equal(crypto.verify(null, Buffer.concat([message,Buffer.from("!")]), publicKey, valid), false);
    for (const [mode, error] of [
      ["fail", /command failed/],
      ["oversize", /output limit/], ["stderr-oversize", /output limit/],
      ["short", /exactly 2420/], ["long", /exactly 2420/],
      ["nonhex", /exactly 2420/], ["multiline", /exactly 2420/],
    ]) {
      assert.throws(() => invokeExternalMldsa44(command(mode), message), e =>
        error.test(e.message) && !e.message.includes(marker), mode);
    }
    const start = performance.now();
    assert.throws(() => invokeExternalMldsa44(command("delay"), message, 150), /timed out/);
    assert.ok(performance.now()-start < 1500, "timed-out foreground child did not return promptly");
    assert.throws(() => invokeExternalMldsa44("", message), /configuration/);
    for (const invalid of [0, -1, NaN, Infinity, 1.5, 30_001]) {
      assert.throws(() => invokeExternalMldsa44(command("sign"), message, invalid), /configuration/);
    }
    console.log("external PQ signer: actual synthetic signature, wrong-message, environment separation, bounded/redacted failures, timeout passed");
  } finally {
    for (const [key, value] of before) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    fs.rmSync(dir, {recursive:true,force:true});
  }
}
