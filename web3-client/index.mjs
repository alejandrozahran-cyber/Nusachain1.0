// ZaraX web3 client — zero dependencies (Node >= 18 built-ins only).
//
// Revived 2026-12-20 from the quarantined legacy scripts (archive/README.md
// §4). This is a real client for the node's actual JSON-RPC surface
// (src/rpc/server.rs), not a generic Ethereum client:
//
//   * Native transfers plus EVM (batch 72-77): eth_call,
//     eth_estimateGas (incl. deployment without `to`),
//     eth_getCode, eth_getStorageAt, eth_getLogs and
//     eth_createAccessList (real tracing, batch 77) are live.
//     Still no eth_sendTransaction and no unlocked-account
//     signing; contract txs are signed locally and submitted
//     via eth_sendRawTransaction.
//   * Three local signing paths producing native/EVM raw txs:
//       1. Ed25519 (native v1): reuses wallet-app/lib.mjs primitives
//          (buildSignedTx) and submits via nusa_sendRawTx.
//       2. secp256k1 (v3 wallet-compat): legacy EIP-155 or EIP-1559
//          transfer signed locally, submitted via eth_sendRawTransaction.
//          Node's crypto cannot sign a Keccak prehash (crypto.sign with a
//          null algorithm defaults to SHA-256 for EC keys — verified), so
//          ECDSA is done here with RFC 6979 deterministic nonces
//          (HMAC-SHA256 from node:crypto) and BigInt curve arithmetic.
//          That arithmetic is NOT constant-time; treat this like other
//          pure-JS signers and only run it on a machine you trust.
//       3. Hybrid native v4: explicit Ed25519 + ML-DSA-44 signer,
//          submitted via nusa_sendRawTx. Local Rust backup loader uses
//          a supporting Node 24+ native provider, not a JS algorithm.
//   * Units: 1 ZRAX = 10^12 native base units. The eth_* adapter scales
//     native base units by 10^6 into an 18-decimal "wei" representation
//     (1 ZRAX = 10^18 wei). Amounts in this library are BigInt native
//     base units unless a name says Wei or ZaraX explicitly.
import crypto from "node:crypto";
import { boundedResponseJson, parseJsonRpcEnvelope } from "../wallet-app/rpc-response.mjs";
const MAX_RPC_RESPONSE_BYTES = 32 * 1024 * 1024;
import {
  DEFAULT_CHAIN_ID,
  addressFromPubkey,
  addressFromHybridPubkeys,
  addressToBytes,
  bech32Decode,
  bech32Encode,
  buildHybridSignedTx,
  buildSignedTx,
  generateKeypair,
  keypairFromSeed,
} from "../wallet-app/lib.mjs";

export {
  DEFAULT_CHAIN_ID,
  addressFromPubkey,
  addressFromHybridPubkeys,
  addressToBytes,
  bech32Decode,
  bech32Encode,
  buildHybridSignedTx,
  buildSignedTx,
  generateKeypair,
  keypairFromSeed,
};

export { createLocalMldsa44Signer, loadRustHybridBackup, parseRustHybridBackup } from "../wallet-app/pq-local.mjs";

export const TESTNET_CHAIN_ID = 1313376901; // src/core/nusa_tx.rs
export const DEFAULT_RPC_URL = "http://127.0.0.1:8545";
export const NATIVE_BASE_UNITS_PER_NUSA = 10n ** 12n;
export const WEI_PER_NATIVE_BASE_UNIT = 10n ** 6n;
export const WEI_PER_NUSA = 10n ** 18n;
/** Fixed fee charged for a v3 (secp256k1 wallet) transfer, native units. */
export const WALLET_FIXED_FEE_NATIVE = 1000n;
/** Default fee for a native Ed25519 transfer (matches wallet-app). */
export const DEFAULT_FEE_NATIVE = 1000n;
/** eth_gasPrice / eth_maxPriorityFeePerGas reported by the node, in wei. */
export const WALLET_GAS_PRICE_WEI = 47620n;
export const ETH_TRANSFER_GAS = 21000n;

// ------------------------------------------------------------------ errors
// Transport failures can embed a configured endpoint in error.message or
// expose arbitrary strings from a custom fetch adapter. Keep only a safe
// HTTP(S) origin and known fixed diagnostic classes; the actual URL remains
// unchanged for the outbound request.
const SAFE_RPC_TRANSPORT_CODES = new Set([
  "ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "ETIMEDOUT", "ECONNRESET",
  "EHOSTUNREACH", "ENETUNREACH", "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT", "UND_ERR_SOCKET", "CERT_HAS_EXPIRED", "DEPTH_ZERO_SELF_SIGNED_CERT",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "ERR_TLS_CERT_ALTNAME_INVALID", "ABORT_ERR",
]);
function rpcDiagnosticOrigin(url) {
  try {
    const parsed = new URL(url);
    return ["http:", "https:"].includes(parsed.protocol) ? parsed.origin : "configured node";
  } catch { return "configured node"; }
}
function rpcTransportFailure(err) {
  for (const code of [err?.cause?.code, err?.code]) {
    if (SAFE_RPC_TRANSPORT_CODES.has(code)) return code;
  }
  if (err?.name === "TimeoutError") return "TimeoutError";
  if (err?.name === "AbortError") return "AbortError";
  return "transport error";
}

/** A JSON-RPC error returned by the node, with code/message preserved. */
export class RpcError extends Error {
  constructor(message, { code = null, data = undefined, method = null, httpStatus = null } = {}) {
    super(message);
    this.name = "RpcError";
    this.code = code;
    this.data = data;
    this.method = method;
    this.httpStatus = httpStatus;
  }
}

/** Raised before signing when the node reports an unexpected chain id. */
export class ChainIdMismatchError extends Error {
  constructor(expected, actual) {
    super(`chain id mismatch: expected ${expected}, node reports ${actual}; refusing to sign`);
    this.name = "ChainIdMismatchError";
    this.expected = expected;
    this.actual = actual;
  }
}

// ------------------------------------------------------------ input checks
function toBigInt(value, label, { allowZero = true } = {}) {
  let out;
  if (typeof value === "bigint") out = value;
  else if (typeof value === "number" && Number.isSafeInteger(value)) out = BigInt(value);
  else if (typeof value === "string" && /^-?\d+$/.test(value.trim())) out = BigInt(value.trim());
  else throw new TypeError(`${label} must be a BigInt, safe integer, or decimal string`);
  if (out < 0n) throw new RangeError(`${label} must not be negative`);
  if (!allowZero && out === 0n) throw new RangeError(`${label} must be greater than zero`);
  return out;
}

function toChainId(value, label = "chainId") {
  const n = typeof value === "bigint" ? Number(value) : value;
  if (!Number.isSafeInteger(n) || n <= 0 || n > 0xffffffff) {
    throw new RangeError(`${label} must be a u32 chain id`);
  }
  return n;
}

/** Encode a non-negative integer as an Ethereum hex quantity ("0x0", ...). */
export function toHexQuantity(value, label = "value") {
  return "0x" + toBigInt(value, label).toString(16);
}

/** Parse an Ethereum hex quantity into a BigInt. Rejects "0x" and junk. */
export function parseHexQuantity(value, label = "hex quantity") {
  if (typeof value !== "string" || !/^0[xX][0-9a-fA-F]+$/.test(value)) {
    throw new TypeError(`${label} must be a 0x-prefixed hex quantity, got ${JSON.stringify(value)}`);
  }
  return BigInt(value.toLowerCase());
}

function assertHexData(value, label) {
  if (typeof value !== "string" || !/^0[xX]([0-9a-fA-F]{2})*$/.test(value)) {
    throw new TypeError(`${label} must be 0x-prefixed even-length hex`);
  }
  return "0x" + value.slice(2).toLowerCase();
}

// ------------------------------------------------------------------- units
/** Native base units -> wei representation (x10^6). */
export function nativeToWei(native) {
  return toBigInt(native, "native amount") * WEI_PER_NATIVE_BASE_UNIT;
}

/**
 * Wei representation -> native base units. Throws if the wei amount is
 * below native precision (not a multiple of 10^6), matching the node's
 * decode_eth_transfer rule.
 */
export function weiToNative(wei) {
  const w = toBigInt(wei, "wei amount");
  if (w % WEI_PER_NATIVE_BASE_UNIT !== 0n) {
    throw new RangeError(
      `value ${w} wei is below native precision (multiples of ${WEI_PER_NATIVE_BASE_UNIT} wei only)`);
  }
  return w / WEI_PER_NATIVE_BASE_UNIT;
}

/** Parse a decimal ZRAX string ("1.5") into native base units (BigInt). */
export function parseNusa(text) {
  if (typeof text !== "string" || !/^\d+(\.\d+)?$/.test(text.trim())) {
    throw new TypeError(`ZRAX amount must be a decimal string like "1.5", got ${JSON.stringify(text)}`);
  }
  const [whole, frac = ""] = text.trim().split(".");
  if (frac.length > 12) {
    throw new RangeError("ZRAX amount has more than 12 decimal places (below 1 native base unit)");
  }
  return BigInt(whole) * NATIVE_BASE_UNITS_PER_NUSA +
    BigInt(frac.padEnd(12, "0") || "0");
}

/** Format native base units as a decimal ZRAX string ("1.5"). */
export function formatNusa(native) {
  const v = toBigInt(native, "native amount");
  const whole = v / NATIVE_BASE_UNITS_PER_NUSA;
  const frac = (v % NATIVE_BASE_UNITS_PER_NUSA).toString().padStart(12, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole.toString();
}

// --------------------------------------------------------------- addresses
const ETH_ADDRESS_RE = /^0[xX][0-9a-fA-F]{40}$/;

export function isEthAddress(value) {
  return typeof value === "string" && ETH_ADDRESS_RE.test(value);
}

export function isNusaAddress(value) {
  if (typeof value !== "string") return false;
  try { addressToBytes(value); return true; } catch { return false; }
}

/** 20 account bytes shared by the 0x and nusa1 forms of an account. */
export function accountBytes(address) {
  if (isEthAddress(address)) return Buffer.from(address.slice(2), "hex");
  if (isNusaAddress(address)) return addressToBytes(address);
  throw new TypeError(`invalid address (expected nusa1... or 0x...): ${JSON.stringify(address)}`);
}

/** Any account address -> native bech32 (nusa1...) form. */
export function toNusaAddress(address) {
  return bech32Encode("nusa", accountBytes(address));
}

/** Any account address -> 0x form (lowercase; same 20 account bytes). */
export function toEthAddress(address) {
  return "0x" + accountBytes(address).toString("hex");
}

// ------------------------------------------------------------------ keccak
// Pure-JS Keccak-256 (original Keccak padding 0x01, not SHA3's 0x06).
// Node/OpenSSL expose keccak-256 on some builds only, so the client does
// not depend on it. Verified against the empty/"abc" vectors and the
// EIP-155 example signing hash in test.mjs.
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// Rotation offsets r[x][y], flattened as [x + 5*y].
const KECCAK_ROT = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];
const MASK64 = (1n << 64n) - 1n;
const rotl64 = (x, n) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64);

function keccakF1600(state) {
  for (let round = 0; round < 24; round++) {
    const c = new Array(5), d = new Array(5);
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d[x];
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], KECCAK_ROT[x + 5 * y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] =
          b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & b[((x + 2) % 5) + 5 * y]) & MASK64;
      }
    }
    state[0] ^= KECCAK_RC[round];
  }
}

/** Keccak-256 of a Buffer/Uint8Array/string (UTF-8). Returns a Buffer. */
export function keccak256(input) {
  const data = Buffer.isBuffer(input) ? input
    : input instanceof Uint8Array ? Buffer.from(input)
    : Buffer.from(String(input), "utf8");
  const rate = 136; // 1088-bit rate for 256-bit output
  const state = new Array(25).fill(0n);
  const absorb = (block) => {
    for (let i = 0; i < block.length; i++) {
      state[(i >> 3) % 25] ^= BigInt(block[i]) << BigInt(8 * (i % 8));
    }
    keccakF1600(state);
  };
  let offset = 0;
  while (offset + rate <= data.length) {
    absorb(data.subarray(offset, offset + rate));
    offset += rate;
  }
  const last = Buffer.alloc(rate);
  data.copy(last, 0, offset);
  last[data.length - offset] ^= 0x01; // Keccak domain suffix
  last[rate - 1] ^= 0x80; // pad10*1
  absorb(last);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number((state[(i >> 3) % 25] >> BigInt(8 * (i % 8))) & 0xffn);
  }
  return out;
}

// -------------------------------------------------------------- secp256k1
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};
const mod = (a, m) => ((a % m) + m) % m;
function modInv(a, m) {
  // Extended Euclidean algorithm; m is prime (p and n both are) and
  // callers never pass a multiple of m.
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error("modular inverse does not exist");
  return mod(oldS, m);
}

function pointAdd(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  if (p1.x === p2.x && mod(p1.y + p2.y, SECP_P) === 0n) return null;
  const slope = p1.x === p2.x && p1.y === p2.y
    ? mod(3n * p1.x * p1.x * modInv(2n * p1.y, SECP_P), SECP_P)
    : mod((p2.y - p1.y) * modInv(p2.x - p1.x, SECP_P), SECP_P);
  const x = mod(slope * slope - p1.x - p2.x, SECP_P);
  return { x, y: mod(slope * (p1.x - x) - p1.y, SECP_P) };
}
function pointMul(scalar, point = SECP_G) {
  let result = null, addend = point, k = mod(scalar, SECP_N);
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

const bigintTo32 = (v) => Buffer.from(v.toString(16).padStart(64, "0"), "hex");
const bytesToBigint = (buf) => (buf.length === 0 ? 0n : BigInt("0x" + buf.toString("hex")));

/** Accept a secp256k1 private key as 32 bytes or a 64-char hex string. */
export function secp256k1PrivateKeyBytes(privateKey) {
  let bytes;
  if (typeof privateKey === "string") {
    const hex = privateKey.startsWith("0x") || privateKey.startsWith("0X")
      ? privateKey.slice(2) : privateKey;
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new TypeError("secp256k1 private key must be 32 bytes (64 hex chars)");
    }
    bytes = Buffer.from(hex, "hex");
  } else if (privateKey instanceof Uint8Array && privateKey.length === 32) {
    bytes = Buffer.from(privateKey);
  } else {
    throw new TypeError("secp256k1 private key must be 32 bytes or a 64-char hex string");
  }
  const d = bytesToBigint(bytes);
  if (d === 0n || d >= SECP_N) throw new RangeError("secp256k1 private key out of range [1, n)");
  return bytes;
}

/** EIP-55 checksummed form of a 0x address. */
export function checksumEthAddress(address) {
  const lower = toEthAddress(address).slice(2);
  const hash = keccak256(lower).toString("hex");
  let out = "0x";
  for (let i = 0; i < 40; i++) out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/**
 * Derive the account for a secp256k1 private key: the 0x address is
 * keccak256(uncompressed pubkey)[12..], and the nusa1 address is the
 * bech32 form of the same 20 account bytes (shared account namespace).
 */
export function secp256k1Account(privateKey) {
  const d = bytesToBigint(secp256k1PrivateKeyBytes(privateKey));
  const pub = pointMul(d);
  const publicKeyBytes = Buffer.concat([Buffer.from([0x04]), bigintTo32(pub.x), bigintTo32(pub.y)]);
  const account = keccak256(publicKeyBytes.subarray(1)).subarray(12);
  const ethAddress = checksumEthAddress("0x" + account.toString("hex"));
  return { ethAddress, nusaAddress: bech32Encode("nusa", account), publicKeyBytes };
}

// RFC 6979 deterministic nonce generation (HMAC-SHA256), as used by
// k256/libsecp256k1. Yields candidate k values until one is accepted.
function* rfc6979Candidates(privateKeyBytes, digest) {
  const h1 = bigintTo32(mod(bytesToBigint(digest), SECP_N)); // bits2octets
  const hmac = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
  let v = Buffer.alloc(32, 0x01);
  let k = Buffer.alloc(32, 0x00);
  k = hmac(k, Buffer.concat([v, Buffer.from([0x00]), privateKeyBytes, h1]));
  v = hmac(k, v);
  k = hmac(k, Buffer.concat([v, Buffer.from([0x01]), privateKeyBytes, h1]));
  v = hmac(k, v);
  for (;;) {
    v = hmac(k, v);
    const candidate = bytesToBigint(v);
    if (candidate >= 1n && candidate < SECP_N) yield candidate;
    k = hmac(k, Buffer.concat([v, Buffer.from([0x00])]));
    v = hmac(k, v);
  }
}

/**
 * ECDSA-sign a 32-byte digest (already hashed, e.g. Keccak-256 of the
 * unsigned tx). Returns { r, s, recoveryId } as BigInts/number with
 * low-s normalisation (EIP-2), matching what the node accepts.
 */
export function secp256k1SignDigest(privateKey, digest) {
  const keyBytes = secp256k1PrivateKeyBytes(privateKey);
  if (!(digest instanceof Uint8Array) || digest.length !== 32) {
    throw new TypeError("digest must be 32 bytes");
  }
  const d = bytesToBigint(keyBytes);
  const z = bytesToBigint(Buffer.from(digest));
  for (const k of rfc6979Candidates(keyBytes, Buffer.from(digest))) {
    const pointR = pointMul(k);
    const r = mod(pointR.x, SECP_N);
    if (r === 0n) continue;
    let s = mod(modInv(k, SECP_N) * (z + r * d), SECP_N);
    if (s === 0n) continue;
    let recoveryId = Number(pointR.y & 1n) | (pointR.x >= SECP_N ? 2 : 0);
    if (s > SECP_N / 2n) { s = SECP_N - s; recoveryId ^= 1; }
    // Node quirk (src/core/eth_tx.rs + eth_signed_payload): a signature
    // whose r or s has a leading zero byte is rejected either as a
    // non-canonical encoding or on payload reconstruction. Take the
    // next RFC 6979 candidate instead of emitting an unusable tx.
    if (r < 2n ** 248n || s < 2n ** 248n) continue;
    return { r, s, recoveryId };
  }
}

// --------------------------------------------------------------------- RLP
function rlpEncodeBytes(data) {
  if (data.length === 1 && data[0] < 0x80) return Buffer.from(data);
  if (data.length < 56) return Buffer.concat([Buffer.from([0x80 + data.length]), data]);
  const len = Buffer.from(data.length.toString(16).padStart(
    data.length.toString(16).length % 2 ? data.length.toString(16).length + 1
      : data.length.toString(16).length, "0"), "hex");
  return Buffer.concat([Buffer.from([0xb7 + len.length]), len, data]);
}
function rlpEncodeUint(value) {
  const v = toBigInt(value, "RLP integer");
  if (v === 0n) return rlpEncodeBytes(Buffer.alloc(0));
  let hex = v.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  return rlpEncodeBytes(Buffer.from(hex, "hex"));
}
function rlpEncodeList(items) {
  const payload = Buffer.concat(items);
  if (payload.length < 56) return Buffer.concat([Buffer.from([0xc0 + payload.length]), payload]);
  let hex = payload.length.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const len = Buffer.from(hex, "hex");
  return Buffer.concat([Buffer.from([0xf7 + len.length]), len, payload]);
}

/**
 * Build and sign a v3 secp256k1 native transfer exactly as the node's
 * decode_eth_transfer expects: legacy EIP-155 (type 0) or EIP-1559
 * (type 2), empty data, empty access list, value a multiple of 10^6 wei.
 * The charged fee is always WALLET_FIXED_FEE_NATIVE (1000 native units);
 * gas parameters only have to cover it, excess headroom is not charged.
 *
 * amountNative is in native base units (or pass valueWei instead).
 * Returns { raw, hash, signingHash, from, fromNusa, to, toNusa, ... }.
 */
export function buildEthTransferTx(privateKey, {
  to,
  amountNative,
  valueWei,
  nonce,
  sequence,
  chainId = DEFAULT_CHAIN_ID,
  type = 2,
  gasLimit = ETH_TRANSFER_GAS,
  gasPrice = WALLET_GAS_PRICE_WEI,
  maxFeePerGas = WALLET_GAS_PRICE_WEI,
  maxPriorityFeePerGas = WALLET_GAS_PRICE_WEI,
} = {}) {
  if (to === undefined) throw new TypeError("to address is required");
  const toBytes = accountBytes(to);
  if ((amountNative === undefined) === (valueWei === undefined)) {
    throw new TypeError("pass exactly one of amountNative / valueWei");
  }
  const amount = amountNative !== undefined
    ? toBigInt(amountNative, "amountNative") : weiToNative(valueWei);
  const value = nativeToWei(amount);
  const txNonce = toBigInt(nonce ?? sequence ?? (() => {
    throw new TypeError("nonce (sequence) is required");
  })(), "nonce");
  if (txNonce > 0xffffffffffffffffn) throw new RangeError("nonce exceeds u64");
  const cid = toChainId(chainId);
  const gas = toBigInt(gasLimit, "gasLimit");
  if (gas < ETH_TRANSFER_GAS) {
    throw new RangeError(`gas limit too low: ${gas}, minimum ${ETH_TRANSFER_GAS}`);
  }
  if (type !== 0 && type !== 2) {
    throw new RangeError("unsupported Ethereum tx type (only legacy 0 and EIP-1559 2)");
  }
  const price = toBigInt(gasPrice, "gasPrice");
  const maxFee = toBigInt(maxFeePerGas, "maxFeePerGas");
  const priority = toBigInt(maxPriorityFeePerGas, "maxPriorityFeePerGas");
  if (type === 0 && price < WALLET_GAS_PRICE_WEI) {
    throw new RangeError(`gas price too low: ${price}, minimum ${WALLET_GAS_PRICE_WEI} wei`);
  }
  if (type === 2) {
    if (priority > maxFee) throw new RangeError("max priority fee above max fee");
    if (maxFee < WALLET_GAS_PRICE_WEI) {
      throw new RangeError(`max fee too low: ${maxFee}, minimum ${WALLET_GAS_PRICE_WEI} wei`);
    }
  }

  const unsigned = type === 0
    ? rlpEncodeList([
        rlpEncodeUint(txNonce), rlpEncodeUint(price), rlpEncodeUint(gas),
        rlpEncodeBytes(toBytes), rlpEncodeUint(value), rlpEncodeBytes(Buffer.alloc(0)),
        rlpEncodeUint(cid), rlpEncodeUint(0), rlpEncodeUint(0),
      ])
    : Buffer.concat([Buffer.from([0x02]), rlpEncodeList([
        rlpEncodeUint(cid), rlpEncodeUint(txNonce), rlpEncodeUint(priority),
        rlpEncodeUint(maxFee), rlpEncodeUint(gas), rlpEncodeBytes(toBytes),
        rlpEncodeUint(value), rlpEncodeBytes(Buffer.alloc(0)), rlpEncodeList([]),
      ])]);
  const signingHash = keccak256(unsigned);
  const { r, s, recoveryId } = secp256k1SignDigest(privateKey, signingHash);
  if (recoveryId > 1) throw new Error("secp256k1 recovery id overflow; retry");
  const v = type === 0 ? BigInt(cid) * 2n + 35n + BigInt(recoveryId) : BigInt(recoveryId);
  const signed = type === 0
    ? rlpEncodeList([
        rlpEncodeUint(txNonce), rlpEncodeUint(price), rlpEncodeUint(gas),
        rlpEncodeBytes(toBytes), rlpEncodeUint(value), rlpEncodeBytes(Buffer.alloc(0)),
        rlpEncodeUint(v), rlpEncodeUint(r), rlpEncodeUint(s),
      ])
    : Buffer.concat([Buffer.from([0x02]), rlpEncodeList([
        rlpEncodeUint(cid), rlpEncodeUint(txNonce), rlpEncodeUint(priority),
        rlpEncodeUint(maxFee), rlpEncodeUint(gas), rlpEncodeBytes(toBytes),
        rlpEncodeUint(value), rlpEncodeBytes(Buffer.alloc(0)), rlpEncodeList([]),
        rlpEncodeUint(recoveryId), rlpEncodeUint(r), rlpEncodeUint(s),
      ])]);
  const account = secp256k1Account(privateKey);
  return {
    type,
    chainId: cid,
    nonce: txNonce,
    from: account.ethAddress,
    fromNusa: account.nusaAddress,
    to: checksumEthAddress("0x" + toBytes.toString("hex")),
    toNusa: bech32Encode("nusa", toBytes),
    amountNative: amount,
    valueWei: value,
    feeNative: WALLET_FIXED_FEE_NATIVE,
    gasLimit: gas,
    ...(type === 0 ? { gasPrice: price } : { maxFeePerGas: maxFee, maxPriorityFeePerGas: priority }),
    v,
    yParity: recoveryId,
    r: "0x" + bigintTo32(r).toString("hex"),
    s: "0x" + bigintTo32(s).toString("hex"),
    signingHash: "0x" + signingHash.toString("hex"),
    hash: "0x" + keccak256(signed).toString("hex"),
    raw: "0x" + signed.toString("hex"),
  };
}

// ------------------------------------------------------------------ client
function blockTagParam(tag, label = "blockTag") {
  if (tag === undefined || tag === null) return "latest";
  if (tag === "latest" || tag === "pending" || tag === "earliest") return tag;
  if (typeof tag === "string" && /^0[xX][0-9a-fA-F]+$/.test(tag)) {
    return toHexQuantity(parseHexQuantity(tag, label), label);
  }
  if (typeof tag === "bigint" || (typeof tag === "number" && Number.isSafeInteger(tag))) {
    return toHexQuantity(tag, label);
  }
  // The node silently treats unknown tags as "latest"; refuse instead of
  // quietly returning data for a different block than asked.
  throw new TypeError(`${label} must be "latest" | "pending" | "earliest" | block number`);
}

export class NusaClient {
  // Optional local policy, fixed for this client instance. This is not
  // node policy discovery or a security boundary against arbitrary code.
  #pqChainId = null;
  /**
   * @param {object} [opts]
   * @param {string} [opts.rpcUrl] node JSON-RPC URL (default local node)
   * @param {number|null} [opts.expectedChainId] chain id signing helpers
   *   verify against the node before signing (default mainnet
   *   1313376900). Pass TESTNET_CHAIN_ID for testnet, or null to sign for
   *   whatever chain the node reports (still fetched and used, just not
   *   pinned — not recommended).
   * @param {Function} [opts.fetchImpl] fetch implementation (tests)
   * @param {number} [opts.timeoutMs] per-request timeout, 0 = none
   * @param {boolean} [opts.requirePq=false] local hybrid native-v4-only
   *   transaction policy; requires a pinned expected chain id
   */
  constructor({
    rpcUrl = DEFAULT_RPC_URL,
    expectedChainId = DEFAULT_CHAIN_ID,
    fetchImpl = globalThis.fetch,
    timeoutMs = 15000,
    requirePq = false,
  } = {}) {
    if (typeof requirePq !== "boolean") throw new TypeError("requirePq must be boolean");
    if (requirePq && expectedChainId === null) throw new TypeError("expectedChainId required for PQ policy");
    if (typeof fetchImpl !== "function") throw new TypeError("fetch is not available (Node >= 18 required)");
    this.rpcUrl = String(rpcUrl).replace(/\/$/, "");
    this.expectedChainId = expectedChainId === null ? null : toChainId(expectedChainId, "expectedChainId");
    if (requirePq) this.#pqChainId = this.expectedChainId;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
    this.nextId = 1;
  }

  /** Raw JSON-RPC call. Throws RpcError preserving the node's code/message. */
  async call(method, params = []) {
    if (this.#pqChainId !== null) {
      if (["eth_sendRawTransaction", "eth_sendTransaction", "nusa_sendTx"].includes(method)) {
        throw new TypeError("PQ-required client accepts only native hybrid v4 raw transactions");
      }
      if (method === "nusa_sendRawTx") {
        // Check the existing version/chain header only. The node remains
        // responsible for decoding and verifying both signatures.
        const raw = Array.isArray(params) && params.length === 1 ? params[0] : null;
        const header = "04" + this.#pqChainId.toString(16).padStart(8, "0");
        if (typeof raw !== "string" || !/^0x(?:[0-9a-f]{2})+$/i.test(raw) ||
            !raw.slice(2).toLowerCase().startsWith(header) ||
            raw.length <= 2 + header.length) {
          throw new TypeError("PQ-required raw transaction must use native v4 on the pinned chain");
        }
      }
    }
    let response;
    const id = this.nextId++;
    try {
      response = await this.fetchImpl(this.rpcUrl, {
        // Keep node observations and submissions on the configured URL.
        redirect: "error",
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept-Encoding": "identity" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        ...(this.timeoutMs > 0 ? { signal: AbortSignal.timeout(this.timeoutMs) } : {}),
      });
    } catch (err) {
      throw new RpcError(`cannot reach node RPC at ${rpcDiagnosticOrigin(this.rpcUrl)} (${rpcTransportFailure(err)})`,
        { method });
    }
    let envelope;
    try {
      const body = await boundedResponseJson(response, MAX_RPC_RESPONSE_BYTES);
      envelope = parseJsonRpcEnvelope(body, id);
    } catch (err) {
      throw new RpcError(`node RPC response refused (HTTP ${response.status}): ${err.message}`,
        { method, httpStatus: response.status });
    }
    if (envelope.error) {
      throw new RpcError(envelope.error.message || "JSON-RPC error", {
        code: envelope.error.code,
        data: envelope.error.data,
        method,
        httpStatus: response.ok ? null : response.status,
      });
    }
    if (!response.ok) {
      throw new RpcError(`node RPC HTTP ${response.status}`, { method, httpStatus: response.status });
    }
    return envelope.result;
  }

  // ---- eth_* / net_* / web3_* adapter surface (src/rpc/server.rs) ----
  async getChainId() { return Number(parseHexQuantity(await this.call("eth_chainId"), "eth_chainId")); }
  async netVersion() {
    const result = await this.call("net_version");
    const n = Number(result);
    if (!Number.isSafeInteger(n)) throw new RpcError(`malformed net_version: ${result}`, { method: "net_version" });
    return n;
  }
  async clientVersion() { return this.call("web3_clientVersion"); }
  async netListening() { return this.call("net_listening"); }
  /** false when synced (this node always reports false), else sync object. */
  async syncing() { return this.call("eth_syncing"); }
  /** Always []: the node holds no unlocked accounts. */
  async accounts() { return this.call("eth_accounts"); }
  async blockNumber() { return parseHexQuantity(await this.call("eth_blockNumber"), "eth_blockNumber"); }
  /** Wei. Covers the fixed 1000-native-unit wallet fee at 21000 gas. */
  async gasPrice() { return parseHexQuantity(await this.call("eth_gasPrice"), "eth_gasPrice"); }
  async maxPriorityFeePerGas() {
    return parseHexQuantity(await this.call("eth_maxPriorityFeePerGas"), "eth_maxPriorityFeePerGas");
  }
  /** Balance in wei representation (native base units x10^6). */
  async getBalanceWei(address, blockTag = "latest") {
    accountBytes(address);
    return parseHexQuantity(
      await this.call("eth_getBalance", [address, blockTagParam(blockTag)]), "eth_getBalance");
  }
  /** Account sequence (nonce). "pending" includes mempool txs. */
  async getTransactionCount(address, blockTag = "latest") {
    accountBytes(address);
    return parseHexQuantity(
      await this.call("eth_getTransactionCount", [address, blockTagParam(blockTag)]),
      "eth_getTransactionCount");
  }
  /**
   * Gas estimate: 21000 for a plain transfer; contract calls and
   * deployment (no `to`) are simulated by the node, intrinsic gas
   * included. Accepts { to?, from?, valueWei?/value?, data?,
   * accessList? }.
   */
  async estimateGas(tx = {}) {
    const call = {};
    if (tx.from !== undefined) { accountBytes(tx.from); call.from = tx.from; }
    if (tx.to !== undefined) { accountBytes(tx.to); call.to = tx.to; }
    const value = tx.valueWei ?? tx.value;
    if (value !== undefined) call.value = toHexQuantity(value, "value");
    if (tx.data !== undefined) call.data = assertHexData(tx.data, "data");
    if (tx.accessList !== undefined) call.accessList = tx.accessList;
    return parseHexQuantity(await this.call("eth_estimateGas", [call]), "eth_estimateGas");
  }
  /**
   * Submit an externally signed raw Ethereum transfer (legacy EIP-155 or
   * EIP-1559, e.g. from MetaMask, or buildEthTransferTx). Pass-through:
   * the node decodes, verifies chain id/signature and admits it as a v3
   * tx. Returns the tx hash.
   */
  async sendRawTransaction(rawHex) {
    return this.call("eth_sendRawTransaction", [assertHexData(rawHex, "raw transaction")]);
  }
  /** Ethereum tx object, or null if unknown. */
  async getTransactionByHash(hash) {
    return this.call("eth_getTransactionByHash", [assertHexData(hash, "tx hash")]);
  }
  /** Ethereum receipt object, or null while pending/unknown. */
  async getTransactionReceipt(hash) {
    return this.call("eth_getTransactionReceipt", [assertHexData(hash, "tx hash")]);
  }
  /** Ethereum block object, or null if the height does not exist. */
  async getBlockByNumber(blockTag = "latest", fullTransactions = false) {
    return this.call("eth_getBlockByNumber", [blockTagParam(blockTag), Boolean(fullTransactions)]);
  }
  async getBlockByHash(hash, fullTransactions = false) {
    return this.call("eth_getBlockByHash", [assertHexData(hash, "block hash"), Boolean(fullTransactions)]);
  }
  /** Contract bytecode hex, or "0x" for an EOA. */
  async getCode(address, blockTag = "latest") {
    accountBytes(address);
    return this.call("eth_getCode", [address, blockTagParam(blockTag)]);
  }
  /** Simulated contract call; returns returndata hex. Reverts throw RpcError code 3 with data. */
  async ethCall(tx = {}, blockTag = "latest") {
    const call = { ...tx };
    if (call.value !== undefined && typeof call.value !== "string") {
      call.value = toHexQuantity(call.value, "value");
    }
    return this.call("eth_call", [call, blockTagParam(blockTag)]);
  }
  /** Storage slot value (32-byte hex). */
  async getStorageAt(address, position, blockTag = "latest") {
    accountBytes(address);
    return this.call("eth_getStorageAt",
      [address, toHexQuantity(position, "position"), blockTagParam(blockTag)]);
  }
  /**
   * Batch 77: trace a call and return { accessList, gasUsed }
   * (gasUsed with the list applied; `error` present on revert).
   */
  async createAccessList(tx = {}, blockTag = "latest") {
    const call = { ...tx };
    if (call.value !== undefined && typeof call.value !== "string") {
      call.value = toHexQuantity(call.value, "value");
    }
    return this.call("eth_createAccessList", [call, blockTagParam(blockTag)]);
  }
  /** EVM logs matching { fromBlock?, toBlock?, address?, topics? }. */
  async getLogs(filter = {}) {
    return this.call("eth_getLogs", [filter]);
  }

  // ---- nusa_* native surface ----
  /** Balance in native base units (BigInt). Accepts nusa1... or 0x.... */
  async getBalanceNative(address) {
    const result = await this.call("nusa_getBalance", [toNusaAddress(address)]);
    return toBigInt(result, "nusa_getBalance result");
  }
  /** Account sequence (BigInt). Accepts nusa1... or 0x.... */
  async getSequence(address) {
    const result = await this.call("nusa_getSequence", [toNusaAddress(address)]);
    return toBigInt(result, "nusa_getSequence result");
  }
  async getMempoolSize() {
    return toBigInt(await this.call("nusa_getMempoolSize"), "nusa_getMempoolSize result");
  }
  /** Submit a signed native raw tx (v1/v4, e.g. buildSignedTx/buildHybridSignedTx). Returns hash. */
  async sendRawTx(rawHex) {
    return this.call("nusa_sendRawTx", [assertHexData(rawHex, "raw tx")]);
  }
  /**
   * Submit a pre-signed tx as JSON fields. The node only honours this on
   * a trusted RPC (otherwise: "nusa_sendTx disabled; use nusa_sendRawTx").
   * Prefer sendTransfer/sendRawTx. Params are passed through unchanged:
   * { from, to, amount, fee, sequence, chain_id, version, pubkey,
   *   signature, memo?, pq_pubkey?, pq_signature? } (decimal strings,
   *   hex pubkey/signature/memo).
   */
  async sendTx(txParams) {
    if (!txParams || typeof txParams !== "object") throw new TypeError("txParams object is required");
    return this.call("nusa_sendTx", [txParams]);
  }
  /** Native tx record { hash, height, from, to, amount, fee, ... } or null. */
  async getTx(hash) {
    return this.call("nusa_getTx", [assertHexData(hash, "tx hash")]);
  }
  /** Native block record { height, hash, prev_hash, ts, tx_count } or null. */
  async getBlock(height) {
    return this.call("nusa_getBlock", [toBigInt(height, "height").toString()]);
  }
  async getLatestBlock() { return this.call("nusa_getLatestBlock"); }
  /**
   * Dev-only faucet (node must run with FAUCET_ENABLED=true, never on
   * mainnet). amountNative defaults to the node's configured maximum.
   * Returns { address, amount, balance } with decimal-string amounts.
   */
  async faucet(address, amountNative) {
    const params = amountNative === undefined
      ? [toNusaAddress(address)]
      : [toNusaAddress(address), toBigInt(amountNative, "amountNative", { allowZero: false }).toString()];
    return this.call("nusa_faucet", params);
  }

  // ---- signing helpers ----
  async #verifiedChainId(expectedOverride) {
    const expected = expectedOverride === undefined
      ? this.expectedChainId
      : expectedOverride === null ? null : toChainId(expectedOverride, "expectedChainId");
    if (this.#pqChainId !== null && expected !== this.#pqChainId) {
      throw new TypeError("PQ-required client cannot change its pinned expectedChainId");
    }
    const actual = await this.getChainId();
    if (expected !== null && actual !== expected) throw new ChainIdMismatchError(expected, actual);
    return actual;
  }

  /**
   * Sign (Ed25519, native v1) and submit a transfer via nusa_sendRawTx.
   * Fetches the sender sequence and verifies the node's chain id against
   * expectedChainId BEFORE signing; a mismatch throws ChainIdMismatchError
   * and nothing is signed or sent.
   *
   * Pass `keypair` (from keypairFromSeed/generateKeypair) or `seed`
   * (32-byte Ed25519 seed). amountNative/feeNative are native base units;
   * fee defaults to 1000. An explicit `sequence` skips the fetch (for
   * queueing several txs). Returns the node hash plus the signed tx.
   */
  async sendTransfer({
    keypair,
    seed,
    to,
    amountNative,
    feeNative = DEFAULT_FEE_NATIVE,
    memo = "",
    sequence,
    expectedChainId,
    pqSigner,
  } = {}) {
    if (this.#pqChainId !== null) throw new TypeError("PQ-required client must use sendHybridTransfer");
    if (pqSigner !== undefined || keypair?.hybridOnly || keypair?.pqPublicKeyBytes || keypair?.pqSign) {
      throw new TypeError("use sendHybridTransfer for ML-DSA-44 accounts");
    }
    const kp = keypair ?? (seed !== undefined ? keypairFromSeed(
      seed instanceof Uint8Array ? Buffer.from(seed) : seed) : null);
    if (!kp || !kp.privateKey || !kp.publicKeyBytes || !kp.address) {
      throw new TypeError("pass keypair (keypairFromSeed/generateKeypair) or a 32-byte seed");
    }
    if (to === undefined) throw new TypeError("to address is required");
    const toNusa = toNusaAddress(to);
    const amount = toBigInt(amountNative, "amountNative");
    const fee = toBigInt(feeNative, "feeNative", { allowZero: false });
    const chainId = await this.#verifiedChainId(expectedChainId);
    const seq = sequence === undefined
      ? await this.getSequence(kp.address)
      : toBigInt(sequence, "sequence");
    if (seq > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("sequence exceeds safe integer");
    const tx = buildSignedTx(kp, {
      to: toNusa, amount, fee, sequence: Number(seq), memo, chainId,
    });
    const hash = await this.sendRawTx(tx.raw);
    return { hash, txHash: tx.hash, from: kp.address, to: toNusa,
             amountNative: amount, feeNative: fee, sequence: seq, chainId, raw: tx.raw };
  }

  /**
   * Explicit hybrid Ed25519 + ML-DSA-44 native v4 transfer. No fallback
   * to classical signing. Derives sequence from the hybrid address,
   * checks the selected network before signing, then submits raw bytes.
   * The signer can come from loadRustHybridBackup or a caller-managed
   * synchronous ML-DSA-44 provider implementing buildHybridSignedTx's contract.
   */
  async sendHybridTransfer({
    keypair, pqSigner, to, amountNative,
    feeNative = DEFAULT_FEE_NATIVE, memo = "", sequence, expectedChainId,
  } = {}) {
    if (!keypair?.privateKey || !Buffer.isBuffer(keypair.publicKeyBytes) ||
        pqSigner?.scheme !== "ml-dsa-44" || !Buffer.isBuffer(pqSigner.publicKeyBytes) ||
        typeof pqSigner.sign !== "function") {
      throw new TypeError("explicit Ed25519 keypair and ML-DSA-44 signer required");
    }
    if (expectedChainId === null || (expectedChainId === undefined && this.expectedChainId === null)) {
      throw new TypeError("expectedChainId required for hybrid signing");
    }
    const from = addressFromHybridPubkeys(keypair.publicKeyBytes, pqSigner.publicKeyBytes);
    const toNusa = toNusaAddress(to);
    const amount = toBigInt(amountNative, "amountNative");
    const fee = toBigInt(feeNative, "feeNative", { allowZero: false });
    const chainId = await this.#verifiedChainId(expectedChainId);
    const seq = sequence === undefined ? await this.getSequence(from) : toBigInt(sequence, "sequence");
    if (seq > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("sequence exceeds safe integer");
    const tx = buildHybridSignedTx(keypair, pqSigner, {
      to: toNusa, amount, fee, sequence: Number(seq), memo, chainId,
    });
    // Caller-managed mutable signers must not change account after the
    // sequence lookup. A local restored signer exposes only key copies.
    if (tx.from !== from) throw new Error("hybrid signer identity changed before submission");
    const hash = await this.sendRawTx(tx.raw);
    return { hash, txHash: tx.hash, version: tx.version, from, to: toNusa,
             amountNative: amount, feeNative: fee, sequence: seq, chainId, raw: tx.raw };
  }

  /**
   * Sign (secp256k1, v3) and submit a transfer via eth_sendRawTransaction.
   * Verifies the node's chain id before signing, fetches the pending
   * nonce, and defaults gas parameters from eth_gasPrice unless given.
   * The charged fee is the fixed 1000 native units. Returns the node
   * hash plus the signed tx fields from buildEthTransferTx.
   */
  async sendEthTransfer({
    privateKey,
    to,
    amountNative,
    valueWei,
    type = 2,
    nonce,
    gasLimit,
    gasPrice,
    maxFeePerGas,
    maxPriorityFeePerGas,
    expectedChainId,
  } = {}) {
    if (this.#pqChainId !== null) throw new TypeError("PQ-required client cannot sign EVM transfers");
    if (privateKey === undefined) throw new TypeError("privateKey is required");
    const account = secp256k1Account(privateKey);
    const chainId = await this.#verifiedChainId(expectedChainId);
    const txNonce = nonce === undefined
      ? await this.getTransactionCount(account.ethAddress, "pending")
      : toBigInt(nonce, "nonce");
    let price = gasPrice, maxFee = maxFeePerGas, priority = maxPriorityFeePerGas;
    if ((type === 0 && price === undefined) ||
        (type === 2 && (maxFee === undefined || priority === undefined))) {
      const reported = await this.gasPrice();
      price ??= reported;
      maxFee ??= reported;
      priority ??= reported;
    }
    const tx = buildEthTransferTx(privateKey, {
      to, amountNative, valueWei, nonce: txNonce, chainId, type,
      ...(gasLimit !== undefined ? { gasLimit } : {}),
      gasPrice: price, maxFeePerGas: maxFee, maxPriorityFeePerGas: priority,
    });
    const hash = await this.sendRawTransaction(tx.raw);
    return { ...tx, hash };
  }

  /**
   * Poll eth_getTransactionReceipt until it appears or timeoutMs passes.
   * Note the receipt only exists once the tx is in a block.
   */
  async waitForReceipt(hash, { timeoutMs = 60000, intervalMs = 1000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const receipt = await this.getTransactionReceipt(hash);
      if (receipt !== null && receipt !== undefined) return receipt;
      if (Date.now() >= deadline) {
        throw new RpcError(`timed out after ${timeoutMs}ms waiting for receipt of ${hash}`,
          { method: "eth_getTransactionReceipt" });
      }
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }
}

export default NusaClient;
