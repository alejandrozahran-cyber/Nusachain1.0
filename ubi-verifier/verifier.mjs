// Staging-only World ID v4 uniqueness verification foundation.
// Dependency injection is for trusted server-side SDK integration and tests only.
import { createHash, createPublicKey, randomUUID, verify as verifySignature } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { openSync, closeSync, lstatSync } from "node:fs";
import { addressFromPubkey, bech32Decode } from "../wallet-app/lib.mjs";
import { keccak256 } from "../web3-client/index.mjs";
import { boundedResponseJson } from "../wallet-app/rpc-response.mjs";

const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const MAX_PAYLOAD = 64 * 1024;
const MAX_PENDING = 1000;
const fail = () => { throw new Error("Verification rejected"); };
const canonicalHex = (value) => {
  // Official 4.8.0 SDK types mention decimal; API docs illustrate hex.
  // Normalize either representation and reject non-uint256 values.
  if (typeof value !== "string" || !(/^(?:0x[0-9a-fA-F]{1,64}|[0-9]{1,78})$/.test(value))) fail();
  const n = BigInt(value);
  if (n >= (1n << 256n)) fail();
  return n.toString(16).padStart(64, "0");
};
const validAddress = (address) => {
  if (typeof address !== "string" || address !== address.toLowerCase()) fail();
  try {
    const { hrp, bytes } = bech32Decode(address);
    if (hrp !== "nusa" || bytes.length !== 20) fail();
  } catch { fail(); }
};
const fixedHex = (value, bytes) => {
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-fA-F]+$/.test(value)) fail();
  return Buffer.from(value, "hex");
};
const exactKeys = (obj, keys) => !!obj && typeof obj === "object" && !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length && keys.every(key => Object.hasOwn(obj, key));
const boundedString = (s, max) => typeof s === "string" && s.length > 0 && s.length <= max && /^[!-~]+$/.test(s);

// Field reduction = keccak256(UTF8) >> 8. Internal signal starts with JSON
// array syntax, not 0x, so the official SDK treats it as UTF-8.
export const signalHash = (signal) => "0x00" + keccak256(signal).subarray(0, 31).toString("hex");
const digest = (str) => createHash("sha256").update(str).digest("hex");
const nowSeconds = () => Math.floor(Date.now() / 1000);
const binding = ({ chainFingerprint, rpId, action, nonce, address }) =>
  JSON.stringify(["zarax-ubi-enrollment-v1", "staging", chainFingerprint, rpId, action, nonce, address]);
const authMessage = (row, signal) => JSON.stringify(["zarax-ubi-wallet-ownership-v1", row.id, signal, row.expires_at]);

async function limitedJSON(response) {
  if (!response || response.status !== 200 || !response.body) {
    await response?.body?.cancel().catch(() => {});
    fail();
  }
  // Reuse the bounded streaming response parser: exact UTF-8, unique
  // decoded JSON member names, bounded nesting, finite numbers, no
  // compressed/over-budget response. Never reflect raw proof data.
  try { return await boundedResponseJson(response, MAX_PAYLOAD); }
  catch { fail(); }
}

export class StagingEnrollmentVerifier {
  #db;
  #config;
  #signRequest;
  #fetch;
  #now;

  constructor({ databasePath, appId, rpId, action, chainFingerprint, signRequest, fetchImpl = fetch, now = nowSeconds }) {
    if (!/^app_[A-Za-z0-9_-]{1,128}$/.test(appId ?? "") ||
        !/^rp_[A-Za-z0-9_-]{1,128}$/.test(rpId ?? "") ||
        !/^[a-z0-9_-]{1,64}$/.test(action ?? "") ||
        !/^[a-f0-9]{64}$/.test(chainFingerprint ?? "") ||
        typeof databasePath !== "string" || databasePath === ":memory:" ||
        typeof signRequest !== "function" || typeof fetchImpl !== "function") fail();
    this.#config = Object.freeze({ appId, rpId, action, chainFingerprint, environment: "staging" });
    this.#signRequest = signRequest;
    this.#fetch = fetchImpl;
    this.#now = now;
    // Use one private directory per deployment. Pre-create the file with 0600.
    try { closeSync(openSync(databasePath, "wx", 0o600)); } catch (e) { if (e.code !== "EEXIST") throw e; }
    const stat = lstatSync(databasePath);
    if (!stat.isFile() || (stat.mode & 0o077) !== 0) fail();
    this.#db = new DatabaseSync(databasePath);
    try {
      this.#db.exec(`
        PRAGMA busy_timeout=5000;
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS scope(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
          address TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS verified_enrollments(
          nullifier_digest TEXT PRIMARY KEY, address TEXT UNIQUE NOT NULL,
          verified_at INTEGER NOT NULL, expires_at_min INTEGER NOT NULL);
      `);
      const scope = JSON.stringify(this.#config);
      this.#db.prepare("INSERT OR IGNORE INTO scope VALUES(1, ?)").run(scope);
      if (this.#db.prepare("SELECT value FROM scope WHERE id=1").get().value !== scope) fail();
    } catch (e) { this.#db.close(); throw e; }
  }

  close() { this.#db.close(); }

  // Called by a trusted server using the official IDKit RP-signing SDK.
  // The signer accepts only the server's configured action, never a caller action.
  async issue(address) {
    validAddress(address);
    const t = this.#now();
    const signed = await this.#signRequest(this.#config.action);
    if (!signed || !boundedString(signed.nonce, 128) || !boundedString(signed.sig, 512) ||
        !Number.isSafeInteger(signed.createdAt) || !Number.isSafeInteger(signed.expiresAt) ||
        Math.abs(t - signed.createdAt) > 30 || signed.expiresAt <= t ||
        signed.expiresAt - signed.createdAt > 3600) fail();
    const row = {
      id: randomUUID(), nonce: signed.nonce, address, issued_at: signed.createdAt,
      expires_at: Math.min(signed.expiresAt, t + 300),
    };
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      this.#db.prepare("DELETE FROM pending WHERE expires_at <= ?").run(t);
      if (this.#db.prepare("SELECT count(*) AS n FROM pending").get().n >= MAX_PENDING) fail();
      if (this.#db.prepare("SELECT 1 FROM verified_enrollments WHERE address=?").get(address)) fail();
      this.#db.prepare("INSERT INTO pending VALUES(?,?,?,?,?)").run(row.id,row.nonce,row.address,row.issued_at,row.expires_at);
      this.#db.exec("COMMIT");
    } catch { this.#db.exec("ROLLBACK"); fail(); }
    const signal = binding({ ...this.#config, ...row });
    return {
      id: row.id, app_id: this.#config.appId, action: this.#config.action,
      environment: "staging", allow_legacy_proofs: false,
      rp_context: { rp_id: this.#config.rpId, nonce: signed.nonce,
        created_at: signed.createdAt, expires_at: signed.expiresAt, signature: signed.sig },
      challenge_expires_at: row.expires_at, signal, ownership_message: authMessage(row, signal),
    };
  }

  // Server receives a complete IDKit result from an explicitly consenting client.
  // It must never send wallet private keys, raw biometrics or proof dumps/logs.
  async verify({ id, publicKeyHex, signatureHex, result }) {
    if (typeof id !== "string" || !/^[0-9a-f-]{36}$/.test(id)) fail();
    const row = this.#db.prepare("SELECT * FROM pending WHERE id=?").get(id);
    if (!row || row.expires_at <= this.#now()) fail();
    const signal = binding({ ...this.#config, ...row });
    const pub = fixedHex(publicKeyHex, 32);
    const sig = fixedHex(signatureHex, 64);
    if (addressFromPubkey(pub) !== row.address ||
        !verifySignature(null, Buffer.from(authMessage(row, signal)),
          createPublicKey({ key: Buffer.concat([SPKI, pub]), format: "der", type: "spki" }), sig)) fail();

    let wire, sent;
    try {
      wire = JSON.stringify(result);
      if (typeof wire !== "string" || Buffer.byteLength(wire) > MAX_PAYLOAD) fail();
      sent = JSON.parse(wire);
    } catch { fail(); }
    // Reject extraneous fields rather than forwarding potentially private data.
    // The permitted complete IDKit v4 PoH response is forwarded unchanged.
    if (!exactKeys(sent, ["protocol_version","nonce","action","environment","responses"]) ||
        sent.protocol_version !== "4.0" || sent.environment !== "staging" ||
        sent.action !== this.#config.action || sent.nonce !== row.nonce ||
        "session_id" in sent || !Array.isArray(sent.responses) || sent.responses.length !== 1) fail();
    const p = sent.responses[0];
    if (!exactKeys(p, ["identifier","issuer_schema_id","expires_at_min","signal_hash","nullifier","proof"]) ||
        p.identifier !== "proof_of_human" || p.issuer_schema_id !== 1 ||
        "session_nullifier" in p || !Array.isArray(p.proof) || p.proof.length !== 5 ||
        !Number.isSafeInteger(p.expires_at_min) || p.expires_at_min < row.issued_at ||
        canonicalHex(p.signal_hash) !== canonicalHex(signalHash(signal))) fail();
    p.proof.forEach(canonicalHex);
    const nullifier = canonicalHex(p.nullifier);
    if (/^0+$/.test(nullifier)) fail();

    // Only the pinned HTTPS endpoint, no redirects; forwarded unchanged.
    let verified;
    try {
      const response = await this.#fetch("https://developer.world.org/api/v4/verify/" + this.#config.rpId, {
        method: "POST", headers: { "content-type": "application/json", "accept-encoding": "identity" },
        body: wire, redirect: "error", signal: AbortSignal.timeout(10000),
      });
      verified = await limitedJSON(response);
    } catch { fail(); }
    const v = verified?.results?.[0];
    if (verified?.success !== true || verified.environment !== "staging" ||
        verified.action !== this.#config.action || !Array.isArray(verified.results) ||
        verified.results.length !== 1 || v?.success !== true || v.identifier !== "proof_of_human" ||
        canonicalHex(v.nullifier) !== nullifier ||
        (verified.nullifier !== undefined && canonicalHex(verified.nullifier) !== nullifier)) fail();

    const t = this.#now();
    if (row.expires_at <= t) fail();
    // Store no raw nullifier: canonical 256-bit value digested with stable scope.
    // Never reset the scope to permit repeat participation.
    const nullifierDigest = digest(JSON.stringify([this.#config.rpId, this.#config.action, "staging", nullifier]));
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const consumed = this.#db.prepare("DELETE FROM pending WHERE id=? AND nonce=? AND expires_at>?").run(id,row.nonce,t);
      if (consumed.changes !== 1) fail();
      this.#db.prepare("INSERT INTO verified_enrollments VALUES(?,?,?,?)").run(nullifierDigest,row.address,t,p.expires_at_min);
      this.#db.exec("COMMIT");
    } catch { this.#db.exec("ROLLBACK"); fail(); }
    // Not authorization, not /ubi/verify request, never submit on a live chain.
    return { status: "staging-verified", usable_for_chain: false, address: row.address,
      nullifier_digest: nullifierDigest, verified_at: t, expires_at_min: p.expires_at_min };
  }
}
