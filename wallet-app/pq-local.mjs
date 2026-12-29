// Optional local ML-DSA-44 provider for Rust gen_nusa_tx v4 backups.
// Node's native crypto provider implements FIPS 204 pure mode. No JS
// implementation of the signature algorithm and no secret is sent out.
import crypto from "node:crypto";
import fs from "node:fs";
import { addressFromHybridPubkeys, keypairFromSeed } from "./lib.mjs";

const SCHEME = "ml-dsa-44";
const MAX_BACKUP_BYTES = 8192;
// ML-DSA-44 OID 2.16.840.1.101.3.4.3.17. RFC 9881 layout:
// PKCS#8 privateKey OCTET STRING containing [0] IMPLICIT 32-byte seed;
// SPKI publicKey BIT STRING with zero unused bits, 1312 raw key bytes.
// Use the native provider for seed expansion and signing; reject any
// unexpected key type, representation, or missing provider.
const SEED_PREFIX = Buffer.from("3034020100300b060960864801650304031104228020", "hex");
const PUBLIC_PREFIX = Buffer.from("30820532300b06096086480165030403110382052100", "hex");
const BACKUP_FIELDS = new Set([
  "NUSA_PRIVKEY", "NUSA_PQ_PRIVKEY", "NUSA_SIG_ALG", "NUSA_PQ_SCHEME",
  "NUSA_PQ_PUBKEY", "NUSA_ED25519_PUBKEY", "NUSA_ED25519_ADDRESS",
  "NUSA_HYBRID_ADDRESS",
]);
function decodeHex(value, byteLength, label) {
  if (typeof value !== "string" || !new RegExp(`^(?:0x)?[0-9a-fA-F]{${byteLength * 2}}$`).test(value)) {
    throw new Error(`invalid ${label}`);
  }
  return Buffer.from(value.replace(/^0x/, ""), "hex");
}

/** Native provider only. No fallback to legacy Dilithium, Ed25519, or a mock. */
export function createLocalMldsa44Signer(seed, expectedPublicKey) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32 ||
      !Buffer.isBuffer(expectedPublicKey) || expectedPublicKey.length !== 1312) {
    throw new Error("ML-DSA-44 requires 32-byte seed and 1312-byte public key");
  }
  const der = Buffer.concat([SEED_PREFIX, seed]);
  let privateKey, publicKey, spki;
  try {
    privateKey = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    publicKey = crypto.createPublicKey(privateKey);
    spki = publicKey.export({ format: "der", type: "spki" });
  } catch {
    throw new Error("native ML-DSA-44 provider unavailable; use a supported Node 24+ build with ML-DSA");
  } finally { der.fill(0); }
  if (privateKey.asymmetricKeyType !== SCHEME || publicKey.asymmetricKeyType !== SCHEME ||
      spki.length !== PUBLIC_PREFIX.length + 1312 ||
      !spki.subarray(0, PUBLIC_PREFIX.length).equals(PUBLIC_PREFIX)) {
    throw new Error("native ML-DSA-44 provider returned unexpected key representation");
  }
  const keyBytes = Buffer.from(spki.subarray(PUBLIC_PREFIX.length));
  if (!keyBytes.equals(expectedPublicKey)) throw new Error("ML-DSA-44 backup keypair mismatch");
  return Object.freeze({
    scheme: SCHEME,
    get publicKeyBytes() { return Buffer.from(keyBytes); },
    sign(message) {
      if (!Buffer.isBuffer(message)) throw new TypeError("ML-DSA-44 signing input must be bytes");
      let signature;
      try { signature = crypto.sign(null, message, privateKey); }
      catch { throw new Error("native ML-DSA-44 signing failed"); }
      if (signature.length !== 2420 || !crypto.verify(null, message, publicKey, signature)) {
        throw new Error("native ML-DSA-44 signature self-check failed");
      }
      return signature;
    },
  });
}

/**
 * Parse the explicit eight-field Rust v4 backup. Never source/evaluate it.
 * Reject duplicates, unknown/missing fields, legacy schemes, or inconsistent
 * keys/addresses. Returns local signing objects only; no returned seed bytes.
 * JS strings/provider objects cannot guarantee memory zeroization.
 */
export function parseRustHybridBackup(text) {
  if (typeof text !== "string" || Buffer.byteLength(text) > MAX_BACKUP_BYTES) {
    throw new Error("invalid hybrid backup size");
  }
  const fields = new Map();
  const lines = text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  for (const line of lines) {
    const match = /^([A-Z0-9_]+)=([a-zA-Z0-9_-]+)$/.exec(line);
    if (!match || !BACKUP_FIELDS.has(match[1]) || fields.has(match[1])) {
      throw new Error("invalid or duplicate hybrid backup field");
    }
    fields.set(match[1], match[2]);
  }
  if (fields.size !== BACKUP_FIELDS.size || fields.get("NUSA_SIG_ALG") !== SCHEME ||
      fields.get("NUSA_PQ_SCHEME") !== SCHEME) {
    throw new Error("complete explicit ML-DSA-44 v4 backup required");
  }
  let edSeed, pqSeed, kp;
  try {
    edSeed = decodeHex(fields.get("NUSA_PRIVKEY"), 32, "Ed25519 seed");
    pqSeed = decodeHex(fields.get("NUSA_PQ_PRIVKEY"), 32, "ML-DSA-44 seed");
    const edPublic = decodeHex(fields.get("NUSA_ED25519_PUBKEY"), 32, "Ed25519 public key");
    const pqPublic = decodeHex(fields.get("NUSA_PQ_PUBKEY"), 1312, "ML-DSA-44 public key");
    kp = keypairFromSeed(edSeed);
    if (!kp.publicKeyBytes.equals(edPublic) || kp.address !== fields.get("NUSA_ED25519_ADDRESS")) {
      throw new Error("Ed25519 backup keypair/address mismatch");
    }
    const pqSigner = createLocalMldsa44Signer(pqSeed, pqPublic);
    const address = addressFromHybridPubkeys(edPublic, pqPublic);
    if (address !== fields.get("NUSA_HYBRID_ADDRESS")) throw new Error("hybrid backup address mismatch");
    // Mark the Ed component hybrid-only in this client: a restored hybrid
    // account must not accidentally sign from its separate classical address.
    return Object.freeze({
      keypair: Object.freeze({
        privateKey: kp.privateKey,
        get publicKeyBytes() { return Buffer.from(edPublic); },
        address: kp.address,
        hybridOnly: true,
        hybridAddress: address,
      }),
      pqSigner,
      address,
      ed25519Address: kp.address,
      scheme: SCHEME,
    });
  } finally {
    edSeed?.fill(0);
    pqSeed?.fill(0);
    kp?.seed.fill(0);
  }
}

/** Read an existing private regular file, never create, migrate, or overwrite it. */
export function loadRustHybridBackup(file) {
  if (typeof file !== "string" || !file) throw new TypeError("hybrid backup path required");
  // Fail closed if the OS cannot enforce the private file boundary.
  if (!fs.constants.O_NOFOLLOW || !fs.constants.O_NONBLOCK ||
      typeof process.getuid !== "function") {
    throw new Error("private backup file loading requires Unix no-follow/owner checks");
  }
  let fd, data;
  try {
    const uid = BigInt(process.getuid());
    const max = BigInt(MAX_BACKUP_BYTES);
    function valid(st) {
      return st.isFile() && st.uid === uid && st.nlink === 1n &&
        [0o600n, 0o400n].includes(st.mode & 0o7777n) && st.size >= 1n && st.size <= max;
    }
    function unchanged(a, b) {
      return a.dev === b.dev && a.ino === b.ino && a.uid === b.uid &&
        a.mode === b.mode && a.nlink === b.nlink && a.size === b.size &&
        a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
    }
    // Reject special files and aliased plaintext backups before opening; then
    // enforce the same boundary and file identity on the actual descriptor.
    const before = fs.lstatSync(file, { bigint: true });
    if (!valid(before)) {
      throw new Error("backup must be an owner-only (0600/0400), single-link regular file of bounded size");
    }
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd, { bigint: true });
    if (!valid(st) || !unchanged(before, st)) {
      throw new Error("backup changed before reading");
    }
    data = Buffer.alloc(MAX_BACKUP_BYTES + 1);
    let len = 0, read;
    while (len < data.length && (read = fs.readSync(fd, data, len, data.length - len, null)) > 0) {
      len += read;
    }
    const after = fs.fstatSync(fd, { bigint: true });
    if (BigInt(len) !== st.size || len > MAX_BACKUP_BYTES || !valid(after) ||
        !unchanged(st, after)) throw new Error("backup changed while reading");
    return parseRustHybridBackup(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
      .decode(data.subarray(0, len)));
  } catch (e) {
    if (e.code) throw new Error("could not securely open/read hybrid backup");
    throw e;
  } finally {
    data?.fill(0);
    if (fd !== undefined) fs.closeSync(fd);
  }
}
