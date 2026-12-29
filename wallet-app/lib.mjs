// ZaraX wallet primitives — zero dependencies (Node >= 18 built-ins).
//
// Address derivation and tx encoding mirror src/core/nusa_tx.rs exactly:
//   address  = bech32("nusa", blake3(pubkey)[0..20])        (BIP-173 bech32)
//   unsigned = version(1) || chain_id u32 BE || sequence u64 BE
//              || fee u128 BE || amount u128 BE || to_bytes(20)
//              || pubkey(32) || memo_len u16 BE || memo
//   signature = Ed25519_sign(blake3(unsigned))
//   signed   = unsigned || signature(64)
// Signed module requests mirror src/core/auth.rs:
//   payload = "nusa-signed-request:v1\nPOST\n{path}\n{sha256_hex(body)}\n{nonce}\n{timestamp}"
//   signature = Ed25519_sign(payload as UTF-8)
import crypto from "node:crypto";

// ---------------------------------------------------------------- BLAKE3
// Pure-JS BLAKE3 (unkeyed hash mode), implemented from the BLAKE3 spec.
// Needed because Node/OpenSSL ship BLAKE2 but not BLAKE3, and the chain
// uses BLAKE3 for addresses and tx hashes. Verified against the empty
// test vector and against the Rust node's address derivation (see test.mjs
// and README). Handles inputs of any length (chunk tree included).
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const FLAG_CHUNK_START = 1, FLAG_CHUNK_END = 2, FLAG_PARENT = 4, FLAG_ROOT = 8;
const BLOCK_LEN = 64, CHUNK_LEN = 1024;

const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const add = (...xs) => xs.reduce((a, b) => (a + b) >>> 0, 0);

function g(state, a, b, c, d, mx, my) {
  state[a] = add(state[a], state[b], mx);
  state[d] = rotr(state[d] ^ state[a], 16);
  state[c] = add(state[c], state[d]);
  state[b] = rotr(state[b] ^ state[c], 12);
  state[a] = add(state[a], state[b], my);
  state[d] = rotr(state[d] ^ state[a], 8);
  state[c] = add(state[c], state[d]);
  state[b] = rotr(state[b] ^ state[c], 7);
}

function roundFn(state, m) {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
  return state;
}

function permute(m) { return MSG_PERMUTATION.map((i) => m[i]); }

function wordsFromBlock(block) {
  const words = new Array(16);
  for (let i = 0; i < 16; i++) words[i] = block.readUInt32LE(i * 4);
  return words;
}

// Returns 16 words; first 8 are the chaining value.
function compress(cv, block, counter, blockLen, flags) {
  let m = wordsFromBlock(block);
  const state = [
    cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
    IV[0], IV[1], IV[2], IV[3],
    counter >>> 0, Math.floor(counter / 2 ** 32) >>> 0, blockLen, flags,
  ];
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m);
  const out = new Array(16);
  for (let i = 0; i < 8; i++) {
    out[i] = (state[i] ^ state[i + 8]) >>> 0;
    out[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return out;
}

class Output {
  constructor(cv, block, counter, blockLen, flags) {
    Object.assign(this, { cv, block, counter, blockLen, flags });
  }
  chainingValue() {
    return compress(this.cv, this.block, this.counter, this.blockLen, this.flags).slice(0, 8);
  }
  rootBytes(len) {
    const words = compress(this.cv, this.block, this.counter, this.blockLen,
                           this.flags | FLAG_ROOT);
    const buf = Buffer.alloc(64);
    words.forEach((w, i) => buf.writeUInt32LE(w, i * 4));
    return buf.subarray(0, len); // len <= 64 is all we need (32)
  }
}

class ChunkState {
  constructor(chunkCounter) {
    this.cv = IV.slice();
    this.chunkCounter = chunkCounter;
    this.buf = Buffer.alloc(0);
    this.blocksCompressed = 0;
  }
  get length() { return BLOCK_LEN * this.blocksCompressed + this.buf.length; }
  update(input) {
    let offset = 0;
    while (offset < input.length) {
      if (this.buf.length === BLOCK_LEN) {
        const flags = this.blocksCompressed === 0 ? FLAG_CHUNK_START : 0;
        this.cv = compress(this.cv, this.buf, this.chunkCounter, BLOCK_LEN, flags).slice(0, 8);
        this.blocksCompressed++;
        this.buf = Buffer.alloc(0);
      }
      const want = Math.min(BLOCK_LEN - this.buf.length, input.length - offset);
      this.buf = Buffer.concat([this.buf, input.subarray(offset, offset + want)]);
      offset += want;
    }
  }
  output() {
    const flags = (this.blocksCompressed === 0 ? FLAG_CHUNK_START : 0) | FLAG_CHUNK_END;
    const block = Buffer.alloc(BLOCK_LEN);
    this.buf.copy(block);
    return new Output(this.cv, block, this.chunkCounter, this.buf.length, flags);
  }
}

function parentOutput(leftCv, rightCv) {
  const block = Buffer.alloc(BLOCK_LEN);
  leftCv.forEach((w, i) => block.writeUInt32LE(w, i * 4));
  rightCv.forEach((w, i) => block.writeUInt32LE(w, 32 + i * 4));
  return new Output(IV.slice(), block, 0, BLOCK_LEN, FLAG_PARENT);
}

export function blake3(input, outLen = 32) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
  let chunk = new ChunkState(0);
  const cvStack = [];
  let offset = 0;
  while (offset < data.length) {
    if (chunk.length === CHUNK_LEN) {
      let cv = chunk.output().chainingValue();
      let totalChunks = chunk.chunkCounter + 1;
      while ((totalChunks & 1) === 0) {
        cv = parentOutput(cvStack.pop(), cv).chainingValue();
        totalChunks >>= 1;
      }
      cvStack.push(cv);
      chunk = new ChunkState(chunk.chunkCounter + 1);
    }
    const want = Math.min(CHUNK_LEN - chunk.length, data.length - offset);
    chunk.update(data.subarray(offset, offset + want));
    offset += want;
  }
  let output = chunk.output();
  while (cvStack.length > 0) {
    output = parentOutput(cvStack.pop(), output.chainingValue());
  }
  return Buffer.from(output.rootBytes(outLen));
}

// ---------------------------------------------------------------- bech32
// BIP-173 bech32 (not bech32m), matching the Rust `bech32` crate Variant::Bech32.
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i];
  }
  return chk;
}
function hrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}
function convertBits(data, from, to, pad) {
  let acc = 0, bits = 0;
  const out = [], maxv = (1 << to) - 1;
  for (const value of data) {
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) { bits -= to; out.push((acc >> bits) & maxv); }
  }
  if (pad) { if (bits > 0) out.push((acc << (to - bits)) & maxv); }
  else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) return null;
  return out;
}
export function bech32Encode(hrp, bytes) {
  const data = convertBits(bytes, 8, 5, true);
  const values = hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const mod = polymod(values) ^ 1;
  const checksum = [0, 1, 2, 3, 4, 5].map((i) => (mod >> (5 * (5 - i))) & 31);
  return hrp + "1" + data.concat(checksum).map((d) => CHARSET[d]).join("");
}
export function bech32Decode(addr) {
  if (typeof addr !== "string" || addr.length < 8 || addr.length > 90) throw new Error("invalid bech32 address");
  if (addr !== addr.toLowerCase() && addr !== addr.toUpperCase()) throw new Error("mixed-case bech32 address");
  const s = addr.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1) throw new Error("invalid bech32 address: no separator");
  const hrp = s.slice(0, pos);
  const dataPart = s.slice(pos + 1);
  if (dataPart.length < 6) throw new Error("invalid bech32 address: too short");
  const data = [...dataPart].map((c) => {
    const v = CHARSET.indexOf(c);
    if (v === -1) throw new Error(`invalid bech32 character: ${c}`);
    return v;
  });
  if (polymod(hrpExpand(hrp).concat(data)) !== 1) throw new Error("invalid bech32 checksum");
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes) throw new Error("invalid bech32 data padding");
  return { hrp, bytes: Buffer.from(bytes) };
}

// ---------------------------------------------------------------- keys
// Ed25519 via Node built-in crypto. Raw 32-byte seed <-> KeyObject through
// the fixed PKCS#8 / SPKI DER prefixes for Ed25519 (RFC 8410).
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function keypairFromSeed(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) throw new Error("private key seed must be 32 bytes");
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8",
  });
  const spki = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const publicKeyBytes = Buffer.from(spki.subarray(spki.length - 32));
  return { seed: Buffer.from(seed), privateKey, publicKeyBytes,
           address: addressFromPubkey(publicKeyBytes) };
}
export function generateKeypair() {
  return keypairFromSeed(crypto.randomBytes(32));
}
export function addressFromPubkey(pubkeyBytes) {
  return bech32Encode("nusa", blake3(pubkeyBytes).subarray(0, 20));
}
export function addressFromHybridPubkeys(ed25519PubkeyBytes, pqPubkeyBytes) {
  if (!Buffer.isBuffer(ed25519PubkeyBytes) || ed25519PubkeyBytes.length !== 32) {
    throw new Error("ed25519 public key must be 32 bytes");
  }
  if (!Buffer.isBuffer(pqPubkeyBytes) || pqPubkeyBytes.length !== 1312) {
    throw new Error("ML-DSA-44 public key must be 1312 bytes");
  }
  const preimage = Buffer.concat([
    Buffer.from("nusa-addr:mldsa44:v4", "utf8"),
    ed25519PubkeyBytes,
    pqPubkeyBytes,
  ]);
  return bech32Encode("nusa", blake3(preimage).subarray(0, 20));
}
export function addressToBytes(addr) {
  const { hrp, bytes } = bech32Decode(addr);
  if (hrp !== "nusa") throw new Error(`invalid address prefix: ${hrp} (expected nusa)`);
  if (bytes.length !== 20) throw new Error(`invalid address length: ${bytes.length} (expected 20)`);
  return bytes;
}
export function signBytes(keypair, message) {
  return crypto.sign(null, message, keypair.privateKey);
}

// ---------------------------------------------------------------- tx
export const DEFAULT_CHAIN_ID = 1313376900; // src/rpc/server.rs CHAIN_ID
export const VERSION_ED25519 = 1;
export const VERSION_PQ = 4;

function u128be(value, label) {
  const v = BigInt(value);
  if (v < 0n || v >= 2n ** 128n) throw new Error(`${label} out of u128 range`);
  const buf = Buffer.alloc(16);
  let x = v;
  for (let i = 15; i >= 0; i--) { buf[i] = Number(x & 0xffn); x >>= 8n; }
  return buf;
}

export function buildSignedTx(keypair, { to, amount, fee, sequence, memo = Buffer.alloc(0),
                                         chainId = DEFAULT_CHAIN_ID }) {
  if (keypair.hybridOnly) throw new Error("restored hybrid key requires explicit ML-DSA-44 signing");
  const memoBuf = Buffer.isBuffer(memo) ? memo : Buffer.from(String(memo), "utf8");
  if (memoBuf.length > 0xffff) throw new Error("memo too long (max 65535 bytes)");
  const head = Buffer.alloc(1 + 4 + 8);
  head[0] = 1; // VERSION_ED25519
  head.writeUInt32BE(chainId >>> 0, 1);
  head.writeBigUInt64BE(BigInt(sequence), 5);
  const memoLen = Buffer.alloc(2);
  memoLen.writeUInt16BE(memoBuf.length, 0);
  const unsigned = Buffer.concat([
    head, u128be(fee, "fee"), u128be(amount, "amount"),
    addressToBytes(to), keypair.publicKeyBytes, memoLen, memoBuf,
  ]);
  const hash = blake3(unsigned);
  const signature = signBytes(keypair, hash);
  return {
    from: keypair.address, to, amount: BigInt(amount).toString(),
    fee: BigInt(fee).toString(), sequence: Number(sequence), chainId,
    hash: "0x" + hash.toString("hex"),
    raw: "0x" + Buffer.concat([unsigned, signature]).toString("hex"),
  };
}

function u16be(n, label) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
    throw new Error(`${label} out of u16 range`);
  }
  const buf = Buffer.alloc(2);
  buf.writeUInt16BE(n, 0);
  return buf;
}

/**
 * Build a Hybrid Ed25519 + ML-DSA-44 (`VERSION_PQ = 4`) native transaction
 * matching `src/core/nusa_tx.rs` (`encode_unsigned`, `hash_signing_ed25519`,
 * `hash_signing_pq`, `encode_signed`).
 *
 * `pqSigner` must provide `{ publicKeyBytes: Buffer, sign: (digest: Buffer) => Buffer }`.
 */
export function buildHybridSignedTx(
  keypair,
  pqSigner,
  { to, amount, fee, sequence, memo = Buffer.alloc(0), chainId = DEFAULT_CHAIN_ID },
) {
  if (!pqSigner || pqSigner.scheme !== "ml-dsa-44" || !Buffer.isBuffer(pqSigner.publicKeyBytes) || typeof pqSigner.sign !== "function") {
    throw new Error("pqSigner must explicitly provide scheme ml-dsa-44, publicKeyBytes and sign(digest)");
  }
  const memoBuf = Buffer.isBuffer(memo) ? memo : Buffer.from(String(memo), "utf8");
  if (memoBuf.length > 0xffff) throw new Error("memo too long (max 65535 bytes)");
  const pqPubkeyBytes = Buffer.from(pqSigner.publicKeyBytes);
  if (pqPubkeyBytes.length !== 1312) {
    throw new Error("ML-DSA-44 public key must be 1312 bytes");
  }
  const from = addressFromHybridPubkeys(keypair.publicKeyBytes, pqPubkeyBytes);
  if (keypair.hybridOnly && from !== keypair.hybridAddress) throw new Error("restored hybrid account mismatch");
  const head = Buffer.alloc(1 + 4 + 8);
  head[0] = VERSION_PQ;
  head.writeUInt32BE(chainId >>> 0, 1);
  head.writeBigUInt64BE(BigInt(sequence), 5);
  const unsigned = Buffer.concat([
    head,
    u128be(fee, "fee"),
    u128be(amount, "amount"),
    addressToBytes(to),
    keypair.publicKeyBytes,
    u16be(memoBuf.length, "memo length"),
    memoBuf,
    u16be(pqPubkeyBytes.length, "PQ pubkey length"),
    pqPubkeyBytes,
  ]);
  const txHash = blake3(unsigned);
  const edDigest = blake3(Buffer.concat([Buffer.from("nusa-tx-ed25519:mldsa44:v4", "utf8"), unsigned]));
  const pqDigest = blake3(Buffer.concat([Buffer.from("nusa-tx-pq:mldsa44:v4", "utf8"), unsigned]));
  const edSignature = signBytes(keypair, edDigest);
  const pqSignature = Buffer.from(pqSigner.sign(pqDigest));
  if (pqSignature.length !== 2420) {
    throw new Error("ML-DSA-44 signature must be 2420 bytes");
  }
  return {
    version: VERSION_PQ,
    from,
    to,
    amount: BigInt(amount).toString(),
    fee: BigInt(fee).toString(),
    sequence: Number(sequence),
    chainId,
    hash: "0x" + txHash.toString("hex"),
    raw: "0x" + Buffer.concat([
      unsigned,
      u16be(pqSignature.length, "PQ signature length"),
      pqSignature,
      edSignature,
    ]).toString("hex"),
  };
}

// ---------------------------------------------------------------- keyfile
// Keyfile formats:
//   v1 (legacy, plaintext): {version:1, address, public_key, private_key}
//   v2 (encrypted, default since phase 5):
//     {version:2, address, pubkey,
//      kdf:    {name:"scrypt", N, r, p, keylen, salt:<hex>},
//      cipher: {name:"aes-256-gcm", iv:<hex>, auth_tag:<hex>,
//               ciphertext:<hex>}}
// The v2 plaintext is the raw 32-byte Ed25519 seed. The key is derived
// with scrypt (defaults N=65536, r=8, p=1, keylen=32, 16-byte random
// salt; ~64 MiB memory, a few hundred ms) and the seed is encrypted
// with AES-256-GCM (12-byte random IV, 16-byte auth tag). The address
// and pubkey are plaintext metadata (so `address`/`balance` need no
// password) but are bound into the GCM additional authenticated data,
// so swapping metadata between keyfiles fails authentication.
// Parameters are stored in the file, so defaults can be raised later
// without breaking old keyfiles. Decryption validates parameter
// ranges first, so a hostile keyfile cannot force a huge scrypt
// allocation. There is no password recovery: lose the password, lose
// the key (keep a separate backup of the seed if that matters).
export const KEYFILE_SCRYPT_DEFAULTS = Object.freeze(
  { N: 65536, r: 8, p: 1, keylen: 32 });

function keyfileAad(address, pubkeyHex) {
  return Buffer.from(`nusa-keyfile-v2\n${address}\n${pubkeyHex}`, "utf8");
}

function deriveKeyfileKey(password, { N, r, p, keylen }, salt) {
  // Node's default scrypt maxmem (32 MiB) is below what N=65536 needs.
  const maxmem = Math.max(64 * 1024 * 1024, 256 * N * r * p);
  return crypto.scryptSync(password, salt, keylen, { N, r, p, maxmem });
}

// Batch 26: NEW keyfiles require >= 12 characters (mirrors the web
// wallet). decryptKeyfile still accepts a legacy shorter password
// so existing keyfiles are never locked out.
export const MIN_KEYFILE_PASSWORD_LENGTH = 12;

export function encryptKeyfile(keypair, password, params = KEYFILE_SCRYPT_DEFAULTS) {
  if (typeof password !== "string" || password.length < MIN_KEYFILE_PASSWORD_LENGTH) {
    throw new Error(
      `keyfile password must be at least ${MIN_KEYFILE_PASSWORD_LENGTH} characters ` +
      "(existing keyfiles keep decrypting with their original password)",
    );
  }
  const { N, r, p, keylen } = { ...KEYFILE_SCRYPT_DEFAULTS, ...params };
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const pubkeyHex = "0x" + keypair.publicKeyBytes.toString("hex");
  const key = deriveKeyfileKey(password, { N, r, p, keylen }, salt);
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(keyfileAad(keypair.address, pubkeyHex));
    const ciphertext = Buffer.concat([cipher.update(keypair.seed), cipher.final()]);
    return {
      version: 2,
      warning: "Encrypted ZaraX keyfile (scrypt + AES-256-GCM). " +
        "Anyone with this file AND the password controls the funds. " +
        "Never commit or share it; there is no password recovery.",
      address: keypair.address,
      pubkey: pubkeyHex,
      kdf: { name: "scrypt", N, r, p, keylen, salt: salt.toString("hex") },
      cipher: {
        name: "aes-256-gcm",
        iv: iv.toString("hex"),
        auth_tag: cipher.getAuthTag().toString("hex"),
        ciphertext: ciphertext.toString("hex"),
      },
    };
  } finally {
    key.fill(0);
  }
}

export function plaintextKeyfile(keypair) {
  return {
    version: 1,
    warning: "PRIVATE KEY — plaintext, local dev only. Anyone with this file controls the funds. Never commit or share it.",
    address: keypair.address,
    public_key: "0x" + keypair.publicKeyBytes.toString("hex"),
    private_key: "0x" + keypair.seed.toString("hex"),
  };
}

export function isEncryptedKeyfile(data) {
  return Boolean(data) && data.version === 2;
}

function hexField(value, label, expectedBytes) {
  const hex = String(value || "").replace(/^0x/, "");
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0 ||
      (expectedBytes !== undefined && hex.length !== expectedBytes * 2)) {
    throw new Error(`keyfile has invalid ${label}` +
      (expectedBytes ? ` (expected ${expectedBytes} bytes hex)` : ""));
  }
  return Buffer.from(hex, "hex");
}

// Decrypt a v2 keyfile object. Throws a clear error on a wrong
// password / tampered file (GCM authentication failure) — callers
// should surface it and exit non-zero, never fall back to plaintext.
export function decryptKeyfile(data, password) {
  if (!isEncryptedKeyfile(data)) throw new Error("keyfile is not an encrypted v2 keyfile");
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("keyfile is encrypted: a password is required " +
      "(set NUSA_WALLET_PASSWORD or run in a terminal to be prompted)");
  }
  const kdf = data.kdf || {}, cipherSpec = data.cipher || {};
  if (kdf.name !== "scrypt") throw new Error(`unsupported keyfile kdf: ${kdf.name}`);
  if (cipherSpec.name !== "aes-256-gcm") {
    throw new Error(`unsupported keyfile cipher: ${cipherSpec.name}`);
  }
  const { N, r, p, keylen } = kdf;
  const paramsOk = Number.isInteger(N) && N >= 1024 && N <= 2 ** 20 &&
    (N & (N - 1)) === 0 &&
    Number.isInteger(r) && r >= 1 && r <= 32 &&
    Number.isInteger(p) && p >= 1 && p <= 16 &&
    keylen === 32 && N * r * p <= 2 ** 21;
  if (!paramsOk) throw new Error("keyfile has out-of-range scrypt parameters; refusing to decrypt");
  const salt = hexField(kdf.salt, "kdf.salt", 16);
  const iv = hexField(cipherSpec.iv, "cipher.iv", 12);
  const authTag = hexField(cipherSpec.auth_tag, "cipher.auth_tag", 16);
  const ciphertext = hexField(cipherSpec.ciphertext, "cipher.ciphertext", 32);
  const pubkeyHex = String(data.pubkey || data.public_key || "").toLowerCase();
  if (!data.address || !/^0x[0-9a-f]{64}$/.test(pubkeyHex)) {
    throw new Error("keyfile is missing a valid address/pubkey");
  }
  const key = deriveKeyfileKey(password, { N, r, p, keylen }, salt);
  let seed;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(keyfileAad(data.address, pubkeyHex));
    decipher.setAuthTag(authTag);
    seed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error("wrong password or corrupted/tampered keyfile " +
      "(AES-256-GCM authentication failed)");
  } finally {
    key.fill(0);
  }
  const keypair = keypairFromSeed(seed);
  seed.fill(0);
  if (keypair.address !== data.address ||
      "0x" + keypair.publicKeyBytes.toString("hex") !== pubkeyHex) {
    throw new Error("keyfile address/pubkey do not match the decrypted key");
  }
  return keypair;
}

// Keypair from either keyfile version. v2 requires the password.
export function keypairFromKeyfile(data, password) {
  if (isEncryptedKeyfile(data)) return decryptKeyfile(data, password);
  // Keep explicit v1 and unversioned historical plaintext compatibility,
  // but never interpret an unknown explicit version as a legacy seed.
  if (data && (data.version === 1 || (!Object.hasOwn(data, "version") && data.private_key))) {
    const seed = hexField(data.private_key, "private_key", 32);
    const keypair = keypairFromSeed(seed);
    seed.fill(0);
    if (data.address && data.address !== keypair.address) {
      throw new Error(`keyfile address mismatch: file says ${data.address}, key derives ${keypair.address}`);
    }
    return keypair;
  }
  throw new Error("unrecognized keyfile format (expected version 1 plaintext or version 2 encrypted)");
}

// Address + pubkey without decrypting (v2 stores them as plaintext
// metadata; v1 derives them from the seed). For read-only commands.
export function keyfileIdentity(data) {
  if (isEncryptedKeyfile(data)) {
    const pubkeyHex = String(data.pubkey || data.public_key || "").toLowerCase();
    if (!data.address || !/^0x[0-9a-f]{64}$/.test(pubkeyHex)) {
      throw new Error("keyfile is missing a valid address/pubkey");
    }
    addressToBytes(data.address); // validate bech32 shape
    if (addressFromPubkey(Buffer.from(pubkeyHex.slice(2), "hex")) !== data.address) {
      throw new Error("keyfile address does not match its pubkey metadata");
    }
    return { address: data.address, publicKeyHex: pubkeyHex, encrypted: true };
  }
  const keypair = keypairFromKeyfile(data);
  return {
    address: keypair.address,
    publicKeyHex: "0x" + keypair.publicKeyBytes.toString("hex"),
    encrypted: false,
  };
}

export function canonicalModulePayload(
  method,
  path,
  bodyString,
  nonce,
  timestamp,
  chainId = DEFAULT_CHAIN_ID,
) {
  const bodyHash = crypto.createHash("sha256").update(bodyString, "utf8").digest("hex");
  return `nusa-signed-request:v2\n${chainId >>> 0}\n${String(method).toUpperCase()}\n${path}\n${bodyHash}\n${nonce}\n${timestamp}`;
}

export function canonicalModulePqPayload(
  method,
  path,
  bodyString,
  nonce,
  timestamp,
  chainId = DEFAULT_CHAIN_ID,
) {
  const bodyHash = crypto.createHash("sha256").update(bodyString, "utf8").digest("hex");
  return `nusa-signed-request-pq:mldsa44:v4\n${chainId >>> 0}\n${String(method).toUpperCase()}\n${path}\n${bodyHash}\n${nonce}\n${timestamp}`;
}

// Signed module requests authenticate the exact URI path, not a URL, query,
// or fragment. Reject path text that a WHATWG URL parser would reinterpret.
export function assertDirectModulePath(path) {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") ||
      !/^[\x21-\x7e]+$/.test(path) || /[?#{}\[\]\\]/.test(path) ||
      /%(?![0-9a-fA-F]{2})/.test(path) ||
      path.split("/").some(s => [".", ".."].includes(s.toLowerCase().replace(/%2e/g, ".")))) {
    throw new Error("module path must be an unambiguous direct URI path");
  }
  // Quotes, angle brackets, and other URL-normalized octets must already
  // be encoded by the caller, so signing bytes and transmitted path agree.
  if (new URL("http://127.0.0.1" + path).pathname !== path) {
    throw new Error("module path must be an unambiguous direct URI path");
  }
  return path;
}

// Signed module-request envelope headers (phase 3+, src/core/auth.rs).
export function signedModuleHeaders(keypair, path, bodyString, nonce, timestamp, opts = {}) {
  assertDirectModulePath(path);
  const chainId = opts.chainId ?? DEFAULT_CHAIN_ID;
  const payload = canonicalModulePayload("POST", path, bodyString, nonce, timestamp, chainId);
  const pqPubkey = opts.pqPubkey ?? keypair.pqPublicKeyBytes;
  const pqSign = opts.pqSign ?? keypair.pqSign;

  if (Boolean(pqPubkey) !== Boolean(pqSign) || (keypair.hybridOnly && !pqSign)) throw new Error("incomplete ML-DSA signer");
  if (pqPubkey && pqSign) {
    if (opts.pqScheme !== "ml-dsa-44") throw new Error("explicit ML-DSA-44 scheme required");
    const pqPubkeyBuf = Buffer.isBuffer(pqPubkey)
      ? Buffer.from(pqPubkey)
      : Buffer.from(String(pqPubkey).replace(/^0x/i, ""), "hex");
    const from = addressFromHybridPubkeys(keypair.publicKeyBytes, pqPubkeyBuf);
    if (keypair.hybridOnly && from !== keypair.hybridAddress) throw new Error("restored hybrid account mismatch");
    const signature = signBytes(keypair, Buffer.from(payload, "utf8"));
    const pqPayload = canonicalModulePqPayload("POST", path, bodyString, nonce, timestamp, chainId);
    const pqSignature = Buffer.from(pqSign(Buffer.from(pqPayload, "utf8")));
    if (pqSignature.length !== 2420) throw new Error("ML-DSA-44 signature must be 2420 bytes");
    return {
      "x-nusa-signer": from,
      "x-nusa-pubkey": "0x" + keypair.publicKeyBytes.toString("hex"),
      "x-nusa-nonce": String(nonce),
      "x-nusa-timestamp": String(timestamp),
      "x-nusa-chain-id": String(chainId >>> 0),
      "x-nusa-signature": "0x" + signature.toString("hex"),
      "x-nusa-mldsa44-pubkey": "0x" + pqPubkeyBuf.toString("hex"),
      "x-nusa-mldsa44-sig": "0x" + pqSignature.toString("hex"),
    };
  }

  const signature = signBytes(keypair, Buffer.from(payload, "utf8"));
  return {
    "x-nusa-signer": keypair.address,
    "x-nusa-pubkey": "0x" + keypair.publicKeyBytes.toString("hex"),
    "x-nusa-nonce": String(nonce),
    "x-nusa-timestamp": String(timestamp),
    "x-nusa-chain-id": String(chainId >>> 0),
    "x-nusa-signature": "0x" + signature.toString("hex"),
  };
}

// ---------------------------------------------------------------- chain id + BigInt JSON (batch 49)

/** Parse a configured chain id (env/CLI): a u32 integer, nothing else.
 * The old `Number(process.env.NUSA_CHAIN_ID || DEFAULT)` silently
 * turned garbage into NaN/0 via `>>> 0` at signing time. */
export function parseChainId(raw, fallback = DEFAULT_CHAIN_ID) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const t = String(raw).trim();
  if (!/^\d+$/.test(t)) throw new Error(`chain id tidak valid: ${raw} (harus integer u32)`);
  const n = Number(t);
  if (!Number.isSafeInteger(n) || n <= 0 || n > 0xffffffff) {
    throw new Error(`chain id di luar rentang u32: ${raw}`);
  }
  return n;
}

/** Parse an eth_chainId result (hex quantity / decimal / number). */
export function parseNodeChainId(result) {
  if (typeof result === "number" && Number.isSafeInteger(result) && result > 0) return result;
  if (typeof result === "string") {
    const t = result.trim().toLowerCase();
    const n = t.startsWith("0x") ? Number.parseInt(t.slice(2), 16)
      : /^\d+$/.test(t) ? Number(t) : NaN;
    if (Number.isSafeInteger(n) && n > 0) return n;
  }
  return null;
}

/** Fail closed unless the node reports exactly the configured chain.
 * Signing for a chain the node is not on (or vice versa) must never
 * proceed on assumption. */
export function assertNodeChainId(reported, expectedChainId) {
  const actual = parseNodeChainId(reported);
  if (actual !== expectedChainId) {
    throw new Error(
      `node berada di chain ID ${actual === null ? "tidak dapat dibaca" : actual}, ` +
      `bukan ${expectedChainId} (NUSA_CHAIN_ID). Dibatalkan — periksa NUSA_RPC_URL/NUSA_CHAIN_ID.`);
  }
  return actual;
}

/** JSON.stringify that emits BigInt values as raw integer literals.
 * Token amounts/supply are u128 on-chain; routing them through Number
 * (the old token-create/token-transfer) silently rounded anything
 * above 2^53. Negative BigInts are rejected: amounts are unsigned. */
export function stringifyWithBigInt(value) {
  if (value === null) return "null";
  if (typeof value === "bigint") {
    if (value < 0n) throw new Error("BigInt negatif tidak boleh di JSON amount");
    return value.toString();
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("number tidak finite di JSON");
    return JSON.stringify(value);
  }
  if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(stringifyWithBigInt).join(",") + "]";
  if (typeof value === "object") {
    const parts = [];
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      parts.push(JSON.stringify(k) + ":" + stringifyWithBigInt(v));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`tipe tidak didukung di JSON: ${typeof value}`);
}

// ---------------------------------------------------------------- BIP39
// BIP39 mnemonic (English wordlist only) + deterministic Ed25519
// derivation (phase 6). Zero dependencies: SHA-256 / PBKDF2-HMAC-SHA512 /
// HMAC-SHA512 are Node built-ins.
//
// Derivation design (documented, stable — changing any step changes
// every address, so treat it as consensus for this wallet):
//   1. entropy (128 bit = 12 words, 256 bit = 24 words; import also
//      accepts 15/18/21) + SHA-256 checksum bits -> BIP39 mnemonic.
//   2. BIP39 seed (64 bytes) = PBKDF2-HMAC-SHA512(mnemonic NFKD,
//      salt = "mnemonic" + passphrase NFKD, 2048 iterations).
//      Passphrase defaults to "" (the optional BIP39 "25th word").
//      It is NOT the keyfile password: a different passphrase derives
//      a different wallet, and the checksum cannot detect a wrong one.
//   3. SLIP-0010 Ed25519 HD derivation (hardened only, as SLIP-0010
//      requires for Ed25519): master = HMAC-SHA512(key="ed25519 seed",
//      data=BIP39 seed); each child = HMAC-SHA512(key=chain code,
//      data=0x00 || parent key || index+2^31 big-endian).
//      Path: m/44'/1313376900'/account'/0'
//        44'          BIP44 purpose
//        1313376900'  coin type = ZaraX chain_id. This is a private,
//                     UNREGISTERED SLIP-44 coin type (chosen because
//                     it cannot collide with sequentially-registered
//                     types in practice); other wallets will not
//                     derive this address from the mnemonic unless
//                     they implement this exact path.
//        account'     account index, default 0
//        0'           external/change level, fixed 0 (one address
//                     per account; no address-index level)
//   4. The final 32-byte SLIP-0010 key is the Ed25519 seed; address
//      derivation is then identical to every other wallet key.
// The mnemonic itself is never stored in the keyfile: the encrypted
// v2 keyfile holds only the derived 32-byte seed, exactly like a
// random-seed wallet. Recovery is mnemonic (+passphrase/account) OR
// keyfile+password; either alone is sufficient, so protect both.
//
// Official English wordlist (bitcoin/bips bip-0039/english.txt).
// Integrity: SHA-256 of the words joined by "\n" with a trailing
// "\n" is 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda
// (asserted in test.mjs, together with the official BIP39 vectors).
export const BIP39_WORDLIST = Object.freeze((
  "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo"
).split(" "));
const BIP39_INDEX = new Map(BIP39_WORDLIST.map((w, i) => [w, i]));

export function entropyToMnemonic(entropy) {
  if (!Buffer.isBuffer(entropy) || ![16, 20, 24, 28, 32].includes(entropy.length)) {
    throw new Error("BIP39 entropy must be 16, 20, 24, 28 or 32 bytes");
  }
  const checksumBits = (entropy.length * 8) / 32;
  const hash = crypto.createHash("sha256").update(entropy).digest();
  // BigInt bit packing: entropy bits followed by the first
  // checksumBits of SHA-256(entropy), split into 11-bit word indices.
  let bits = BigInt("0x" + entropy.toString("hex"));
  bits = (bits << BigInt(checksumBits)) |
    BigInt(hash[0] >> (8 - checksumBits));
  const wordCount = (entropy.length * 8 + checksumBits) / 11;
  const words = [];
  for (let i = wordCount - 1; i >= 0; i--) {
    words[i] = BIP39_WORDLIST[Number((bits >> BigInt(11 * (wordCount - 1 - i))) & 0x7ffn)];
  }
  return words.join(" ");
}

// Normalize user input: NFKD, lowercase, collapse any whitespace run
// to single spaces. Returns the word array (no validation here).
export function normalizeMnemonic(mnemonic) {
  const text = Array.isArray(mnemonic) ? mnemonic.join(" ") : String(mnemonic ?? "");
  const normalized = text.normalize("NFKD").toLowerCase().trim().replace(/\s+/g, " ");
  return normalized === "" ? [] : normalized.split(" ");
}

// Validate word count, wordlist membership and the BIP39 checksum.
// Returns the recovered entropy Buffer; throws with a specific reason
// (unknown word position / invalid checksum) on any failure.
export function mnemonicToEntropy(mnemonic) {
  const words = normalizeMnemonic(mnemonic);
  if (![12, 15, 18, 21, 24].includes(words.length)) {
    throw new Error(`invalid mnemonic: expected 12, 15, 18, 21 or 24 words, got ${words.length}`);
  }
  let bits = 0n;
  words.forEach((word, i) => {
    const index = BIP39_INDEX.get(word);
    if (index === undefined) {
      throw new Error(`invalid mnemonic: word #${i + 1} is not in the BIP39 English wordlist`);
    }
    bits = (bits << 11n) | BigInt(index);
  });
  const checksumBits = (words.length * 11) / 33;
  const entropyBits = words.length * 11 - checksumBits;
  const entropyValue = bits >> BigInt(checksumBits);
  const givenChecksum = Number(bits & ((1n << BigInt(checksumBits)) - 1n));
  const entropy = Buffer.from(
    entropyValue.toString(16).padStart(entropyBits / 4, "0"), "hex");
  const hash = crypto.createHash("sha256").update(entropy).digest();
  const expectedChecksum = hash[0] >> (8 - checksumBits);
  if (givenChecksum !== expectedChecksum) {
    throw new Error("invalid mnemonic: checksum mismatch " +
      "(a word is wrong or out of order — check the phrase and try again)");
  }
  return entropy;
}

export function isValidMnemonic(mnemonic) {
  try { mnemonicToEntropy(mnemonic); return true; } catch { return false; }
}

export function generateMnemonic(wordCount = 24) {
  if (wordCount !== 12 && wordCount !== 24) {
    throw new Error("generateMnemonic supports 12 or 24 words");
  }
  return entropyToMnemonic(crypto.randomBytes(wordCount === 12 ? 16 : 32));
}

// BIP39 seed (64 bytes). Validates the checksum first, so a typo'd
// phrase can never silently derive a different wallet. The optional
// passphrase is the BIP39 "25th word" — not the keyfile password.
export function mnemonicToSeed(mnemonic, passphrase = "") {
  const words = normalizeMnemonic(mnemonic);
  mnemonicToEntropy(words); // throws on unknown word / bad checksum
  return crypto.pbkdf2Sync(
    words.join(" ").normalize("NFKD"),
    ("mnemonic" + String(passphrase ?? "")).normalize("NFKD"),
    2048, 64, "sha512");
}

export const NUSA_DERIVATION_COIN_TYPE = DEFAULT_CHAIN_ID; // 1313376900
export function nusaDerivationPath(account = 0) {
  return `m/44'/${NUSA_DERIVATION_COIN_TYPE}'/${account}'/0'`;
}

// SLIP-0010 Ed25519 derivation from a 64-byte BIP39 seed along
// m/44'/1313376900'/account'/0' (all hardened). Returns the 32-byte
// Ed25519 seed. Exported for tests / future account support.
export function ed25519SeedFromBip39Seed(bip39Seed, account = 0) {
  if (!Buffer.isBuffer(bip39Seed) || bip39Seed.length !== 64) {
    throw new Error("BIP39 seed must be 64 bytes");
  }
  if (!Number.isInteger(account) || account < 0 || account >= 2 ** 31) {
    throw new Error("account index must be an integer in [0, 2^31)");
  }
  const hmac = (key, data) =>
    crypto.createHmac("sha512", key).update(data).digest();
  let node = hmac(Buffer.from("ed25519 seed", "utf8"), bip39Seed);
  for (const index of [44, NUSA_DERIVATION_COIN_TYPE, account, 0]) {
    const indexBuf = Buffer.alloc(4);
    indexBuf.writeUInt32BE(index + 2 ** 31, 0); // hardened
    node = hmac(node.subarray(32),
      Buffer.concat([Buffer.from([0]), node.subarray(0, 32), indexBuf]));
  }
  return Buffer.from(node.subarray(0, 32));
}

export function keypairFromMnemonic(mnemonic, { passphrase = "", account = 0 } = {}) {
  const seed = ed25519SeedFromBip39Seed(mnemonicToSeed(mnemonic, passphrase), account);
  try { return keypairFromSeed(seed); } finally { seed.fill(0); }
}
