// Offline self-test: node test.mjs
// Vectors cross-checked against the Rust implementation
// (src/bin/gen_nusa_tx.rs with the deterministic dev seed 0x01*32,
// the same dev key family scripts/acceptance_phase3.py uses).
import assert from "node:assert";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import http from "node:http";
import { fileURLToPath } from "node:url";
import { blake3, bech32Decode, keypairFromSeed, addressToBytes,
         addressFromHybridPubkeys, buildSignedTx, buildHybridSignedTx,
         canonicalModulePayload, canonicalModulePqPayload, signedModuleHeaders,
         DEFAULT_CHAIN_ID, VERSION_PQ,
         encryptKeyfile, decryptKeyfile, plaintextKeyfile,
         keypairFromKeyfile, keyfileIdentity, isEncryptedKeyfile,
         BIP39_WORDLIST, entropyToMnemonic, mnemonicToEntropy,
         mnemonicToSeed, generateMnemonic, isValidMnemonic,
         keypairFromMnemonic, nusaDerivationPath,
         parseChainId, parseNodeChainId, assertNodeChainId,
         stringifyWithBigInt } from "./lib.mjs";

// BLAKE3 empty-input test vector from the BLAKE3 spec.
assert.equal(blake3(Buffer.alloc(0)).toString("hex"),
  "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

// Fixed deterministic BLAKE3 boundary vectors (native provider cross-check).
for (const [length, digest] of [
  [63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"],
  [64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"],
  [65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"],
  [1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"],
  [1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"],
  [1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"],
  [2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"],
  [3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"],
  [4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"],
  [8193, "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b"],
  [16385, "1dabe216be2578830263b049de1639f39f05a4da616b9b78c7a5e4e41662fd1f"],
]) {
  const data = Buffer.alloc(length);
  for (let i = 0; i < length; i++) data[i] = i % 251;
  assert.equal(blake3(data).toString("hex"), digest, "BLAKE3 length " + length);
}

// Rust gen_nusa_tx, NUSA_PRIVKEY=0x0101...01 (32 bytes):
//   From address: nusa1sdtp4kee3lv8lrn7mqe3hle0ew29wv7ve8g7mx
//   Public key:   0x8a88e3dd...f6f5c
//   default tx (to=self, amount=10000, fee=1, sequence=0) raw hex below.
const kp = keypairFromSeed(Buffer.alloc(32, 1));
assert.equal(kp.address, "nusa1sdtp4kee3lv8lrn7mqe3hle0ew29wv7ve8g7mx");
assert.equal(kp.publicKeyBytes.toString("hex"),
  "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c");
const tx = buildSignedTx(kp, { to: kp.address, amount: 10000n, fee: 1n, sequence: 0 });
assert.equal(tx.raw,
  "0x014e488a8400000000000000000000000000000000000000000000000100000000000000000000000000002710" +
  "83561adb398fd87f8e7ed8331bff2fcb945733cc8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c" +
  "0000" +
  "1fb0ff1d81acb9f302f078fb165da214add5738540683b4851b48c5c170437fda4fecd6b883e4af5aaa8ba8153daeda6a2c6a9fef6cf49fcb35fde70eb41ab0b");

// bech32 round-trip + checksum rejection.
assert.equal(addressToBytes(kp.address).length, 20);
assert.equal(bech32Decode(kp.address).hrp, "nusa");
assert.throws(() => addressToBytes(kp.address.slice(0, -1) + "q"));

// Signed-module envelope shape (signature itself is verified by the node).
const headers = signedModuleHeaders(kp, "/token/transfer", "{}", "42", 1700000000);
assert.equal(headers["x-nusa-signer"], kp.address);
assert.equal(headers["x-nusa-chain-id"], String(DEFAULT_CHAIN_ID));
assert.match(headers["x-nusa-signature"], /^0x[0-9a-f]{128}$/);
assert.match(headers["x-nusa-pubkey"], /^0x[0-9a-f]{64}$/);
const expectedPayload = canonicalModulePayload("POST", "/token/transfer", "{}", "42", 1700000000, DEFAULT_CHAIN_ID);
assert.ok(expectedPayload.startsWith(`nusa-signed-request:v2\n${DEFAULT_CHAIN_ID}\nPOST\n/token/transfer\n`));
assert.equal(
  crypto.verify(null, Buffer.from(expectedPayload, "utf8"),
    crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), kp.publicKeyBytes]),
      format: "der", type: "spki",
    }),
    Buffer.from(headers["x-nusa-signature"].slice(2), "hex")),
  true);

// Hybrid PQ address derivation & module/tx signing (C2-1, C2-2, C2-3).
const fakePqPk1 = Buffer.alloc(1312, 0xaa);
const fakePqPk2 = Buffer.alloc(1312, 0xbb);
const kp2 = keypairFromSeed(Buffer.alloc(32, 2));
const hyb11 = addressFromHybridPubkeys(kp.publicKeyBytes, fakePqPk1);
const hyb21 = addressFromHybridPubkeys(kp2.publicKeyBytes, fakePqPk1);
const hyb12 = addressFromHybridPubkeys(kp.publicKeyBytes, fakePqPk2);
assert.notEqual(hyb11, hyb21);
assert.notEqual(hyb11, hyb12);
assert.notEqual(hyb11, kp.address);

let capturedPqPayload = null;
const hybridHeaders = signedModuleHeaders(kp, "/token/transfer", "{}", "42", 1700000000, {
  chainId: 999,
  pqScheme: "ml-dsa-44",
  pqPubkey: fakePqPk1,
  pqSign: (msg) => {
    capturedPqPayload = msg.toString("utf8");
    return Buffer.alloc(2420, 0xcd);
  },
});
assert.equal(hybridHeaders["x-nusa-signer"], hyb11);
assert.equal(hybridHeaders["x-nusa-chain-id"], "999");
assert.equal(hybridHeaders["x-nusa-mldsa44-pubkey"], "0x" + fakePqPk1.toString("hex"));
assert.equal(hybridHeaders["x-nusa-mldsa44-sig"], "0x" + Buffer.alloc(2420, 0xcd).toString("hex"));
assert.equal(
  capturedPqPayload,
  canonicalModulePqPayload("POST", "/token/transfer", "{}", "42", 1700000000, 999),
);
assert.notEqual(
  canonicalModulePayload("POST", "/token/transfer", "{}", "42", 1700000000, 999),
  capturedPqPayload,
);

let capturedTxPqDigest = null;
const hybridTx = buildHybridSignedTx(
  kp,
  {
    scheme: "ml-dsa-44",
    publicKeyBytes: fakePqPk1,
    sign: (digest) => {
      capturedTxPqDigest = Buffer.from(digest);
      return Buffer.alloc(2420, 0xef);
    },
  },
  { to: kp2.address, amount: 500n, fee: 2n, sequence: 7, memo: Buffer.from("pq") },
);
assert.equal(hybridTx.version, VERSION_PQ);
assert.equal(hybridTx.from, hyb11);
const rawHybBuf = Buffer.from(hybridTx.raw.slice(2), "hex");
assert.equal(rawHybBuf[0], VERSION_PQ);
assert.equal(Buffer.isBuffer(capturedTxPqDigest) && capturedTxPqDigest.length, 32);
assert.notEqual("0x" + capturedTxPqDigest.toString("hex"), hybridTx.hash);

// ------------------------------------------------- encrypted keyfile (v2)
const PASSWORD = "correct horse battery staple";
const encrypted = encryptKeyfile(kp, PASSWORD);
assert.equal(encrypted.version, 2);
assert.equal(encrypted.address, kp.address);
assert.equal(encrypted.pubkey, "0x" + kp.publicKeyBytes.toString("hex"));
assert.equal(encrypted.kdf.name, "scrypt");
assert.ok(encrypted.kdf.N >= 32768 && encrypted.cipher.name === "aes-256-gcm");
assert.ok(isEncryptedKeyfile(encrypted));
// No seed material anywhere in the serialized file.
assert.ok(!JSON.stringify(encrypted).includes(kp.seed.toString("hex")));
assert.equal(encrypted.private_key, undefined);

// Round-trip: same key, and signing is byte-identical to plaintext.
const decrypted = decryptKeyfile(encrypted, PASSWORD);
assert.equal(decrypted.address, kp.address);
assert.ok(decrypted.seed.equals(kp.seed));
assert.equal(
  buildSignedTx(decrypted, { to: kp.address, amount: 10000n, fee: 1n, sequence: 0 }).raw,
  tx.raw);
assert.deepEqual(
  signedModuleHeaders(decrypted, "/token/transfer", "{}", "42", 1700000000),
  headers);

// Batch 26: new keyfiles require >= 12 chars; legacy short-password
// keyfiles still decrypt (crafted manually, encrypt now refuses).
assert.throws(() => encryptKeyfile(kp, "short-pass"), /at least 12 characters/);
{
  const salt = Buffer.alloc(16, 9);
  const iv = Buffer.alloc(12, 8);
  const key = crypto.scryptSync("abcd", salt, 32,
    { N: 65536, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
  const pubkeyHex = "0x" + kp.publicKeyBytes.toString("hex");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`nusa-keyfile-v2\n${kp.address}\n${pubkeyHex}`, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(kp.seed), cipher.final()]);
  const legacy = {
    version: 2, address: kp.address, pubkey: pubkeyHex,
    kdf: { name: "scrypt", N: 65536, r: 8, p: 1, keylen: 32, salt: salt.toString("hex") },
    cipher: { name: "aes-256-gcm", iv: iv.toString("hex"),
              auth_tag: cipher.getAuthTag().toString("hex"),
              ciphertext: ciphertext.toString("hex") },
  };
  assert.equal(decryptKeyfile(legacy, "abcd").address, kp.address);
}

// Wrong password and tampering fail cleanly; empty password rejected.
assert.throws(() => decryptKeyfile(encrypted, "wrong password"), /wrong password/);
assert.throws(() => decryptKeyfile(encrypted, ""), /password is required/);
const tampered = JSON.parse(JSON.stringify(encrypted));
tampered.cipher.ciphertext =
  (tampered.cipher.ciphertext[0] === "0" ? "1" : "0") + tampered.cipher.ciphertext.slice(1);
assert.throws(() => decryptKeyfile(tampered, PASSWORD), /wrong password or corrupted/);
const swappedMeta = JSON.parse(JSON.stringify(encrypted));
swappedMeta.address = keypairFromSeed(Buffer.alloc(32, 2)).address;
assert.throws(() => decryptKeyfile(swappedMeta, PASSWORD), /wrong password or corrupted/);
// Hostile KDF parameters are refused before allocating.
const hostile = JSON.parse(JSON.stringify(encrypted));
hostile.kdf.N = 2 ** 30;
assert.throws(() => decryptKeyfile(hostile, PASSWORD), /out-of-range/);

// v1 plaintext still loads; identity needs no password for either.
assert.equal(keypairFromKeyfile(plaintextKeyfile(kp)).address, kp.address);
assert.deepEqual(keyfileIdentity(encrypted),
  { address: kp.address, publicKeyHex: encrypted.pubkey, encrypted: true });
assert.equal(keyfileIdentity(plaintextKeyfile(kp)).encrypted, false);

// ------------------------------------------------- BIP39 mnemonic (phase 6)
// Official English wordlist integrity (bitcoin/bips english.txt):
// 2048 unique words, SHA-256 of newline-joined list + trailing newline.
assert.equal(BIP39_WORDLIST.length, 2048);
assert.equal(new Set(BIP39_WORDLIST).size, 2048);
assert.equal(BIP39_WORDLIST[0], "abandon");
assert.equal(BIP39_WORDLIST[2047], "zoo");
assert.equal(
  crypto.createHash("sha256").update(BIP39_WORDLIST.join("\n") + "\n").digest("hex"),
  "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");

// Official BIP39 test vectors (trezor/python-mnemonic vectors.json,
// passphrase "TREZOR"): entropy -> mnemonic -> 64-byte seed.
const BIP39_VECTORS = [
  ["00000000000000000000000000000000",
   "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
   "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"],
  ["7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
   "legal winner thank year wave sausage worth useful legal winner thank yellow", null],
  ["ffffffffffffffffffffffffffffffff",
   "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", null],
  ["0000000000000000000000000000000000000000000000000000000000000000",
   "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
   "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"],
  ["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
   "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote", null],
];
for (const [entropyHex, mnemonic, seedHex] of BIP39_VECTORS) {
  assert.equal(entropyToMnemonic(Buffer.from(entropyHex, "hex")), mnemonic);
  assert.equal(mnemonicToEntropy(mnemonic).toString("hex"), entropyHex);
  assert.ok(isValidMnemonic(mnemonic));
  if (seedHex) assert.equal(mnemonicToSeed(mnemonic, "TREZOR").toString("hex"), seedHex);
}
// Normalization: case/extra whitespace do not change the phrase.
assert.ok(isValidMnemonic("  Abandon   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT "));

// Invalid checksum / unknown word / wrong count are all rejected.
assert.throws(() => mnemonicToEntropy("abandon ".repeat(12).trim()), /checksum mismatch/);
assert.throws(() => keypairFromMnemonic("abandon ".repeat(11) + "abandon"), /checksum mismatch/);
assert.throws(() => mnemonicToEntropy("abandon ".repeat(11) + "notaword"), /not in the BIP39/);
assert.throws(() => mnemonicToEntropy("abandon abandon abandon"), /expected 12, 15, 18, 21 or 24/);
assert.equal(isValidMnemonic("zoo ".repeat(12).trim()), false);

// Generation: 12/24 words, always checksum-valid, round-trips entropy.
for (const count of [12, 24]) {
  const generated = generateMnemonic(count);
  assert.equal(generated.split(" ").length, count);
  assert.ok(isValidMnemonic(generated));
  assert.equal(entropyToMnemonic(mnemonicToEntropy(generated)), generated);
}
assert.throws(() => generateMnemonic(13), /12 or 24/);

// Deterministic derivation m/44'/1313376900'/account'/0' (SLIP-0010):
// same mnemonic -> same seed/address across fresh derivations;
// account/passphrase change the address. Regression vector for the
// well-known abandon..about phrase (our path, not an official vector).
assert.equal(nusaDerivationPath(0), "m/44'/1313376900'/0'/0'");
const MNEMONIC = "abandon ".repeat(11) + "about";
const fromMnemonic = keypairFromMnemonic(MNEMONIC);
assert.equal(fromMnemonic.address, "nusa1twg5xnrarcpaqky5mn86ax4egvl6p2rygerakx");
assert.equal(keypairFromMnemonic(MNEMONIC).address, fromMnemonic.address);
assert.ok(keypairFromMnemonic(MNEMONIC).seed.equals(fromMnemonic.seed));
assert.notEqual(keypairFromMnemonic(MNEMONIC, { account: 1 }).address, fromMnemonic.address);
assert.notEqual(keypairFromMnemonic(MNEMONIC, { passphrase: "TREZOR" }).address, fromMnemonic.address);
assert.throws(() => keypairFromMnemonic(MNEMONIC, { account: -1 }), /account index/);

// Mnemonic-derived keys use the same encrypted v2 keyfile: round-trip
// + wrong password, and no mnemonic/seed material in the file.
const mnemonicKeyfile = encryptKeyfile(fromMnemonic, PASSWORD);
assert.equal(decryptKeyfile(mnemonicKeyfile, PASSWORD).address, fromMnemonic.address);
assert.throws(() => decryptKeyfile(mnemonicKeyfile, "wrong password"), /wrong password/);
assert.ok(!JSON.stringify(mnemonicKeyfile).includes("abandon"));
assert.ok(!JSON.stringify(mnemonicKeyfile).includes(fromMnemonic.seed.toString("hex")));

// ------------------------------------------------------------- CLI level
const walletCli = path.join(path.dirname(fileURLToPath(import.meta.url)), "nusa-wallet.mjs");
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nusa-wallet-test-"));
const runCli = (args, env = {}) => spawnSync(process.execPath, [walletCli, ...args], {
  encoding: "utf8",
  env: { ...process.env, NUSA_WALLET_PASSWORD: "", NUSA_MNEMONIC: "",
         NUSA_MNEMONIC_PASSPHRASE: "", ...env },
});
try {
  // create: encrypted by default, mode 0600, no private_key on disk.
  const created = path.join(tmpDir, "created.json");
  let res = runCli(["create", "--out", created], { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  const createdData = JSON.parse(fs.readFileSync(created, "utf8"));
  assert.equal(createdData.version, 2);
  assert.equal(createdData.private_key, undefined);
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(created).mode & 0o777, 0o600);
  }
  // address works without a password; signing with a wrong one fails
  // non-zero before any network access, with a clear error.
  res = runCli(["address", "--keyfile", created]);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).address, createdData.address);
  res = runCli(["send", "--keyfile", created, "--to", createdData.address, "--amount", "1"],
    { NUSA_WALLET_PASSWORD: "nope-nope-nope" });
  assert.notEqual(res.status, 0);
  assert.match(res.stderr, /wrong password/);

  // Raw import requires hidden interactive entry by default; legacy
  // inline import remains compatible but warns without echoing the seed.
  const rawImport = path.join(tmpDir, "raw-import.json");
  res = runCli(["import", "--out", rawImport], { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.notEqual(res.status, 0);
  assert.match(res.stderr, /hidden key entry/);
  assert.equal(fs.existsSync(rawImport), false);
  const testSeed = kp.seed.toString("hex");
  res = runCli(["import", "--key", testSeed, "--out", rawImport],
    { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stderr, /--key can leak/);
  assert.ok(!res.stderr.includes(testSeed) && !res.stdout.includes(testSeed));
  assert.equal(decryptKeyfile(JSON.parse(fs.readFileSync(rawImport, "utf8")), PASSWORD).address,
    kp.address);

  // migrate: plaintext v1 -> encrypted v2, address unchanged.
  const legacy = path.join(tmpDir, "legacy.json");
  fs.writeFileSync(legacy, JSON.stringify(plaintextKeyfile(kp), null, 2), { mode: 0o600 });
  res = runCli(["migrate", "--keyfile", legacy], { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).address, kp.address);
  const migrated = JSON.parse(fs.readFileSync(legacy, "utf8"));
  assert.equal(migrated.version, 2);
  assert.equal(migrated.address, kp.address);
  assert.ok(!fs.readFileSync(legacy, "utf8").includes(kp.seed.toString("hex")));
  assert.equal(decryptKeyfile(migrated, PASSWORD).address, kp.address);
  // Migrating an already-encrypted file is a no-op success.
  res = runCli(["migrate", "--keyfile", legacy], { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /already an encrypted/);

  // --plaintext is explicit and warned about.
  const plain = path.join(tmpDir, "plain.json");
  res = runCli(["create", "--out", plain, "--plaintext"]);
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stderr, /WARNING: --plaintext/);
  assert.equal(JSON.parse(fs.readFileSync(plain, "utf8")).version, 1);

  // create (mnemonic default): phrase on stderr only, never in stdout
  // JSON or the keyfile; import-mnemonic recovers the same address
  // into a fresh encrypted keyfile (different password).
  const mnCreated = path.join(tmpDir, "mn-created.json");
  res = runCli(["create", "--words", "12", "--out", mnCreated],
    { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  const mnCreatedOut = JSON.parse(res.stdout);
  assert.equal(mnCreatedOut.mnemonic_words, 12);
  assert.equal(mnCreatedOut.derivation_path, "m/44'/1313376900'/0'/0'");
  assert.match(res.stderr, /BACK UP THIS 12-WORD RECOVERY MNEMONIC/);
  const shownWords = [...res.stderr.matchAll(/^\s+\d+\.\s+(\S+)$/gm)].map((m) => m[1]);
  assert.equal(shownWords.length, 12);
  const shownMnemonic = shownWords.join(" ");
  assert.ok(isValidMnemonic(shownMnemonic));
  assert.ok(!res.stdout.includes(shownWords[0] + " " + shownWords[1]));
  assert.ok(!fs.readFileSync(mnCreated, "utf8").includes(shownMnemonic));
  assert.equal(keypairFromMnemonic(shownMnemonic).address, mnCreatedOut.address);

  const mnImported = path.join(tmpDir, "mn-imported.json");
  res = runCli(["import-mnemonic", "--out", mnImported],
    { NUSA_WALLET_PASSWORD: "a different password", NUSA_MNEMONIC: shownMnemonic });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).address, mnCreatedOut.address);
  assert.ok(!res.stdout.includes(shownMnemonic) && !res.stderr.includes(shownMnemonic));
  const importedData = JSON.parse(fs.readFileSync(mnImported, "utf8"));
  assert.equal(importedData.version, 2);
  assert.equal(decryptKeyfile(importedData, "a different password").address,
    mnCreatedOut.address);
  assert.throws(() => decryptKeyfile(importedData, PASSWORD), /wrong password/);
  // Signing from the imported keyfile with a wrong password fails
  // before any network access.
  res = runCli(["send", "--keyfile", mnImported, "--to", mnCreatedOut.address, "--amount", "1"],
    { NUSA_WALLET_PASSWORD: "nope-nope-nope" });
  assert.notEqual(res.status, 0);
  assert.match(res.stderr, /wrong password/);

  // import-mnemonic rejects a bad checksum and writes no keyfile.
  const mnBad = path.join(tmpDir, "mn-bad.json");
  res = runCli(["import-mnemonic", "--out", mnBad],
    { NUSA_WALLET_PASSWORD: PASSWORD, NUSA_MNEMONIC: "abandon ".repeat(12).trim() });
  assert.notEqual(res.status, 0);
  assert.match(res.stderr, /checksum mismatch/);
  assert.equal(fs.existsSync(mnBad), false);

  // Default create is 24 words; --no-mnemonic keeps the legacy flow.
  const mn24 = path.join(tmpDir, "mn24.json");
  res = runCli(["create", "--out", mn24], { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).mnemonic_words, 24);
  assert.equal([...res.stderr.matchAll(/^\s+\d+\.\s+(\S+)$/gm)].length, 24);
  const noMn = path.join(tmpDir, "no-mn.json");
  res = runCli(["create", "--no-mnemonic", "--out", noMn],
    { NUSA_WALLET_PASSWORD: PASSWORD });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).mnemonic, null);
  assert.ok(!res.stderr.includes("RECOVERY MNEMONIC"));
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

// Batch 49: chain-id parsing/verification + BigInt token amounts.
assert.equal(parseChainId(undefined), DEFAULT_CHAIN_ID);
assert.equal(parseChainId("1313376901"), 1313376901);
assert.throws(() => parseChainId("abc"));
assert.throws(() => parseChainId("-1"));
assert.throws(() => parseChainId("4294967296"));
assert.equal(parseNodeChainId("0x" + DEFAULT_CHAIN_ID.toString(16)), DEFAULT_CHAIN_ID);
assert.equal(assertNodeChainId("0x" + DEFAULT_CHAIN_ID.toString(16), DEFAULT_CHAIN_ID), DEFAULT_CHAIN_ID);
assert.throws(() => assertNodeChainId("0x1", DEFAULT_CHAIN_ID));
assert.throws(() => assertNodeChainId(null, DEFAULT_CHAIN_ID));
const big = 2n ** 70n + 12345n;
assert.equal(stringifyWithBigInt({ amount: big }), `{"amount":${big.toString()}}`);
assert.equal(JSON.parse(stringifyWithBigInt({ a: [1n, "x"] })).a[0], 1);
assert.throws(() => stringifyWithBigInt({ amount: -1n }));

// Fresh output paths must be exclusive, including when a different
// local process races creation. All input keys here are disposable fixtures.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nusa-wallet-output-test-"));
  const fixtureSeed = kp.seed.toString("hex");
  const baseEnv = { PATH: process.env.PATH, NUSA_WALLET_PASSWORD: PASSWORD };
  const invoke = (args, password = PASSWORD) => spawnSync(process.execPath, [walletCli, ...args], {
    env: { ...baseEnv, NUSA_WALLET_PASSWORD: password }, stdio: "ignore",
  }).status;
  const launch = (args, password = PASSWORD) => spawn(process.execPath, [walletCli, ...args], {
    env: { ...baseEnv, NUSA_WALLET_PASSWORD: password }, stdio: "ignore",
  });
  const done = child => new Promise((resolve, reject) => {
    child.once("close", resolve); child.once("error", reject);
  });
  try {
    if (process.platform !== "win32") {
      const target = path.join(dir, "missing-target");
      const dangling = path.join(dir, "dangling");
      fs.symlinkSync(target, dangling);
      assert.notEqual(invoke(["import", "--key", fixtureSeed, "--out", dangling]), 0);
      assert.ok(fs.lstatSync(dangling).isSymbolicLink() && !fs.existsSync(target));
      const input = path.join(dir, "plaintext-fixture");
      const old = JSON.stringify(plaintextKeyfile(kp));
      fs.writeFileSync(input, old, { mode: 0o600 });
      assert.notEqual(invoke(["migrate", "--keyfile", input, "--out", dangling]), 0);
      assert.ok(fs.readFileSync(input, "utf8") === old, "source fixture must remain unchanged");
      assert.ok(fs.lstatSync(dangling).isSymbolicLink() && !fs.existsSync(target));
      const sentinel = path.join(dir, "sentinel");
      fs.writeFileSync(sentinel, "preserve unrelated fixture", { mode: 0o600 });
      const forced = path.join(dir, "forced-link");
      fs.symlinkSync(sentinel, forced);
      assert.notEqual(invoke(["import", "--key", fixtureSeed, "--out", forced, "--force"]), 0);
      assert.ok(fs.lstatSync(forced).isSymbolicLink());
      const scratchOut = path.join(dir, "scratch-out");
      const child = launch(["import", "--key", fixtureSeed, "--out", scratchOut]);
      const completion = done(child);
      const planted = scratchOut + ".tmp-" + child.pid;
      fs.symlinkSync(sentinel, planted);
      assert.equal(await completion, 0);
      assert.ok(fs.readFileSync(sentinel, "utf8") === "preserve unrelated fixture", "unrelated fixture must not change");
      assert.ok(fs.lstatSync(planted).isSymbolicLink() && fs.lstatSync(scratchOut).isFile());
      assert.equal(fs.statSync(scratchOut).mode & 0o777, 0o600);
    }
    const raceOut = path.join(dir, "race-output");
    const passwords = ["disposable-race-password-a", "disposable-race-password-b"];
    const statuses = await Promise.all(passwords.map(p => done(launch(["import", "--key", fixtureSeed, "--out", raceOut], p))));
    assert.equal(statuses.filter(s => s === 0).length, 1);
    const winning = passwords[statuses.indexOf(0)];
    const losing = passwords[1 - statuses.indexOf(0)];
    const result = JSON.parse(fs.readFileSync(raceOut, "utf8"));
    assert.equal(decryptKeyfile(result, winning).address, kp.address);
    assert.throws(() => decryptKeyfile(result, losing));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true }); // disposable fixtures only
  }
}

// A redirect must not let a different RPC origin supply chain identity
// or receive a disposable API key. No wallet key or network funds used.
for (const status of [302, 307, 308]) {
  let redirected = 0;
  let configured = 0;
  const key = "disposable-test-only-cli-key";
  const sink = http.createServer((req, res) => {
    redirected++;
    req.resume();
    res.end(JSON.stringify({ result: "0x" + DEFAULT_CHAIN_ID.toString(16) }));
  });
  await new Promise(resolve => sink.listen(0, "127.0.0.1", resolve));
  const node = http.createServer((req, res) => {
    configured++;
    assert.equal(req.headers["x-api-key"], key);
    req.resume();
    res.writeHead(status, { Location: `http://127.0.0.1:${sink.address().port}` });
    res.end();
  });
  await new Promise(resolve => node.listen(0, "127.0.0.1", resolve));
  try {
    const cli = fileURLToPath(new URL("./nusa-wallet.mjs", import.meta.url));
    const exit = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [cli, "balance", "--address", kp.address], {
        env: { PATH: process.env.PATH, NUSA_RPC_URL: `http://127.0.0.1:${node.address().port}`, RPC_API_KEY: key },
        stdio: "ignore",
      });
      child.once("error", reject);
      child.once("close", resolve);
    });
    assert.notEqual(exit, 0);
    assert.equal(configured, 1);
    assert.equal(redirected, 0);
  } finally {
    await Promise.all([new Promise(r => node.close(r)), new Promise(r => sink.close(r))]);
  }
}
// Tiny network chunks must stay bounded without retaining each chunk.
{
  const { boundedResponseJson } = await import("./rpc-response.mjs");
  const bytes = Buffer.from(JSON.stringify({ x: "z".repeat(5000) }));
  let idx = 0;
  const stream = new ReadableStream({ pull(controller) {
    if (idx === bytes.length) controller.close();
    else controller.enqueue(bytes.subarray(idx, ++idx));
  } });
  assert.equal((await boundedResponseJson(new Response(stream), bytes.length)).x.length, 5000);
  const oversized = new Response(new ReadableStream({start(controller) {
    controller.enqueue(Buffer.alloc(33)); controller.close();
  }}));
  await assert.rejects(boundedResponseJson(oversized, 32), /size budget/);
}
// Strict shared RPC JSON boundary: escaped duplicates, overflow and
// ambiguous receipts must not reach client-specific interpretation.
{
  const { boundedResponseJson } = await import("./rpc-response.mjs");
  const invalid = [
    '{"jsonrpc":"2.0","id":2,"id":1,"result":123}',
    '{"result":0,"result":123}',
    '{"result":{"x":0,"\\u0078":1}}',
    '{"success":false,"success":true}',
    '{"result":1e309}', '{"result":-1e309}', '\uFEFF{"result":1}',
    '['.repeat(129)+'0'+']'.repeat(129),
  ];
  for (const [i, raw] of invalid.entries()) {
    await assert.rejects(boundedResponseJson(new Response(Buffer.from(raw)), 4096), /valid JSON/, "strict JSON case "+i);
  }
  const valid = { escaped: 'a "key": { [ ] \\', nested: [{x:1},{x:2}], finite:1.25e10, empty:null,
    text:"x".repeat(1024*1024) };
  const bytes=Buffer.from(JSON.stringify(valid));
  assert.deepEqual(await boundedResponseJson(new Response(bytes), bytes.length), valid);
  assert.deepEqual(await boundedResponseJson(new Response('{"\\u0078":1,"nested":[{"x":2}]}'), 4096), {x:1,nested:[{x:2}]});
  console.log("strict RPC JSON: 8 rejected fixtures and valid escaped/large response passed");
}
// Real private HTTP fixtures only: wrong RPC response id cannot verify
// chain identity, signed failure receipts return nonzero, read token key
// remains scoped to the configured origin. The inline seed is a test fixture.
for (const kind of ["wrong-id", "wrong-version", "http-failure", "signed-failed", "signed-pending", "signed-duplicate", "signed-ok", "token-read"]) {
  let signedCalls = 0;
  const key = "fixture-only-wallet-rpc-key";
  const node = http.createServer(async (req, res) => {
    assert.equal(req.headers["x-api-key"], key);
    assert.equal(req.headers["accept-encoding"], "identity");
    if (req.url.startsWith("/token/balance/")) {
      res.end(JSON.stringify({ balance: "5" }));
      return;
    }
    let chunks = []; for await (const x of req) chunks.push(x);
    if (req.url === "/fixture") {
      signedCalls++;
      if (kind === "signed-pending") res.writeHead(202);
      if (kind === "signed-duplicate") { res.end('{"success":false,"success":true}'); return; }
      res.end(JSON.stringify(kind === "signed-ok" ? { success: true } :
        kind === "signed-pending" ? { pending: true } : { success: false, error: "fixture rejection" }));
      return;
    }
    const b = JSON.parse(Buffer.concat(chunks));
    if (kind === "http-failure") res.writeHead(500);
    res.end(JSON.stringify({ jsonrpc: kind === "wrong-version" ? "1.0" : "2.0",
      id: kind === "wrong-id" ? b.id + 1 : b.id,
      result: b.method === "eth_chainId" ? "0x" + DEFAULT_CHAIN_ID.toString(16) : "1" }));
  });
  await new Promise(resolve => node.listen(0, "127.0.0.1", resolve));
  try {
    const cli = fileURLToPath(new URL("./nusa-wallet.mjs", import.meta.url));
    const args = kind.startsWith("signed-") ?
      ["module", "--path", "/fixture", "--body", '{"dummy":true}', "--key", "09".repeat(32)] :
      kind === "token-read" ? ["token-balance", "--token", "0xTOKEN_TEST", "--address", kp.address] :
      ["balance", "--address", kp.address];
    const exit = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [cli, ...args], {
        env: { PATH: process.env.PATH, NUSA_RPC_URL: `http://127.0.0.1:${node.address().port}`, RPC_API_KEY: key },
        stdio: "ignore",
      });
      child.once("error", reject);
      child.once("close", resolve);
    });
    assert.equal(exit === 0, kind === "signed-ok" || kind === "token-read", kind);
    assert.equal(signedCalls, kind.startsWith("signed-") ? 1 : 0);
  } finally {
    node.closeAllConnections();
    await new Promise(r => node.close(r));
  }
}
await import("./keyfile-input-review.test.mjs");
await import("./cli-intent-review.test.mjs");
await import("./rpc-help-privacy.test.mjs");
console.log("wallet self-test: all assertions passed");
