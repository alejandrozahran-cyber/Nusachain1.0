// Test-only in-memory encrypted envelope experiment. The sole input fixture
// uses published, disposable test seeds. No production codec, file I/O,
// wallet migration, signer export, network access or secret persistence.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { parseRustHybridBackup } from "./pq-local.mjs";

const fixture = JSON.parse(fs.readFileSync(new URL("./fixtures/hybrid-v4-interop.json", import.meta.url), "utf8"));
const sample = fixture.rustHeaders;
const disposable = [
  "NUSA_SIG_ALG=ml-dsa-44", "NUSA_PQ_SCHEME=ml-dsa-44",
  "NUSA_PQ_PUBKEY=" + sample["x-nusa-mldsa44-pubkey"],
  "NUSA_ED25519_PUBKEY=" + sample["x-nusa-pubkey"],
  "NUSA_ED25519_ADDRESS=" + fixture.ed25519Address,
  "NUSA_HYBRID_ADDRESS=" + fixture.address,
  "NUSA_PRIVKEY=0x" + "81".repeat(32),
  "NUSA_PQ_PRIVKEY=0x" + "82".repeat(32),
].join("\n") + "\n";
const MAGIC = Buffer.from("ZRXF", "ascii");
const VERSION = 1, SALT = 16, IV = 12, TAG = 16, HEADER = 4 + 1 + 4 + SALT + IV;
const MAX = 8192, MIN = 1;
const domain = Buffer.from("ZaraX test-only hybrid envelope v1\0", "utf8");
function requirePassword(password) {
  if (typeof password !== "string" || Buffer.byteLength(password) < 1 || Buffer.byteLength(password) > 1024) throw new Error("invalid fixture password");
}
function derive(password, salt) {
  requirePassword(password);
  return crypto.scryptSync(password, salt, 32, { N: 65536, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
}
function sealTestFixture(text, password) {
  requirePassword(password);
  if (typeof text !== "string" || Buffer.byteLength(text) < MIN || Buffer.byteLength(text) > MAX) throw new Error("invalid fixture length");
  // Validate pairing with the native providers before sealing. All examples
  // here use disposable material; no call site outside this test exists.
  parseRustHybridBackup(text);
  const plain = Buffer.from(text, "utf8");
  const header = Buffer.alloc(HEADER);
  MAGIC.copy(header); header[4] = VERSION; header.writeUInt32BE(plain.length, 5);
  crypto.randomBytes(SALT + IV).copy(header, 9);
  let key;
  try {
    key = derive(password, header.subarray(9, 9 + SALT));
    const cipher = crypto.createCipheriv("aes-256-gcm", key, header.subarray(9 + SALT, HEADER), { authTagLength: TAG });
    cipher.setAAD(Buffer.concat([domain, header]));
    return Buffer.concat([header, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  } finally { key?.fill(0); plain.fill(0); }
}
function inspectFixture(envelope, password) {
  requirePassword(password);
  if (!Buffer.isBuffer(envelope) || envelope.length < HEADER + TAG + MIN || envelope.length > HEADER + TAG + MAX ||
      !envelope.subarray(0, 4).equals(MAGIC) || envelope[4] !== VERSION) throw new Error("invalid fixture envelope");
  const len = envelope.readUInt32BE(5);
  if (len < MIN || len > MAX || envelope.length !== HEADER + len + TAG) throw new Error("invalid fixture envelope length");
  const header = envelope.subarray(0, HEADER);
  let key, chunk, final, plain;
  try {
    key = derive(password, header.subarray(9, 9 + SALT));
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, header.subarray(9 + SALT), { authTagLength: TAG });
    decipher.setAAD(Buffer.concat([domain, header]));
    decipher.setAuthTag(envelope.subarray(HEADER + len));
    chunk = decipher.update(envelope.subarray(HEADER, HEADER + len));
    final = decipher.final(); // authenticate BEFORE decoding or parsing any bytes
    plain = Buffer.concat([chunk, final]);
    const text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
    const recovered = parseRustHybridBackup(text);
    // Deliberately return public identity only, not signing objects or seeds.
    return Object.freeze({ scheme: recovered.scheme, address: recovered.address, ed25519Address: recovered.ed25519Address });
  } finally { key?.fill(0); chunk?.fill(0); final?.fill(0); plain?.fill(0); }
}
const pass = "disposable fixture password, not a wallet password";
const expected = { scheme: "ml-dsa-44", address: fixture.address, ed25519Address: fixture.ed25519Address };

test("disposable paired backup roundtrip returns only exact public identity", () => {
  const a = sealTestFixture(disposable, pass), b = sealTestFixture(disposable, pass);
  assert.notDeepEqual(a, b);
  assert.deepEqual(inspectFixture(a, pass), expected);
  assert.deepEqual(inspectFixture(b, pass), expected);
  assert.ok(!a.includes(Buffer.from("NUSA_PRIVKEY")));
});
test("wrong password or modified salt, nonce, ciphertext and tag cannot be inspected", () => {
  const envelope = sealTestFixture(disposable, pass);
  assert.throws(() => inspectFixture(envelope, "wrong"));
  for (const i of [9, 9 + SALT, HEADER, envelope.length - 1]) {
    const bad = Buffer.from(envelope); bad[i] ^= 1;
    assert.throws(() => inspectFixture(bad, pass));
  }
});
test("malformed format and mismatched backup identity refused", () => {
  const envelope = sealTestFixture(disposable, pass);
  const version = Buffer.from(envelope); version[4] ^= 1;
  const length = Buffer.from(envelope); length.writeUInt32BE(MAX + 1,5);
  for (const bad of [version, length, envelope.subarray(0,-1), Buffer.concat([envelope, Buffer.alloc(1)]), Buffer.alloc(HEADER + TAG + MAX + 1)]) assert.throws(() => inspectFixture(bad, pass));
  assert.throws(() => inspectFixture(envelope,""));
  assert.throws(() => sealTestFixture(disposable.replace(fixture.address,fixture.ed25519Address),pass));
  assert.throws(() => sealTestFixture(disposable.replace("NUSA_PQ_SCHEME=ml-dsa-44","NUSA_PQ_SCHEME=dilithium2"),pass));
  assert.throws(() => sealTestFixture(disposable.replace("81".repeat(32),"83".repeat(32)),pass));
});
