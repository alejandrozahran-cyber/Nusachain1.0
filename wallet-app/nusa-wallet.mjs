#!/usr/bin/env node
// ZaraX CLI wallet (phase 4, keyfile encryption phase 5,
// BIP39 mnemonic phase 6).
// Zero dependencies, Node >= 18.
//
// The private key is generated/imported and used ONLY locally to sign.
// It is never sent to the node: the node receives signed raw txs and
// signed-request headers (pubkey + signature) only.
//
// Keyfiles are encrypted by default (v2: scrypt + AES-256-GCM, see
// lib.mjs). The password comes from env NUSA_WALLET_PASSWORD or an
// interactive no-echo prompt; it is never logged or written anywhere.
// Read-only commands (address/balance/faucet/token-balance) use the
// plaintext address/pubkey metadata and need no password; signing
// commands (send/token-*/module) decrypt in memory.
//
// Amounts are raw integer units (the chain's smallest unit), exactly as
// the RPC reports them. No decimal conversion is applied.
//
// Usage: node nusa-wallet.mjs <command> [options]   (see --help)
import fs from "node:fs";
import path from "node:path";
import { invokeExternalMldsa44 } from "./pq-external.mjs";
import {
  generateKeypair, keypairFromSeed, addressToBytes, addressFromHybridPubkeys,
  buildSignedTx, buildHybridSignedTx,
  signedModuleHeaders, assertDirectModulePath, DEFAULT_CHAIN_ID,
  parseChainId, assertNodeChainId, stringifyWithBigInt,
  encryptKeyfile, plaintextKeyfile, isEncryptedKeyfile,
  keypairFromKeyfile, decryptKeyfile, keyfileIdentity,
  generateMnemonic, keypairFromMnemonic, normalizeMnemonic,
  nusaDerivationPath,
} from "./lib.mjs";
import { loadRustHybridBackup } from "./pq-local.mjs";
import { boundedResponseJson, parseJsonRpcEnvelope, parseUniqueRpcJson, isObject } from "./rpc-response.mjs";

const MAX_RPC_RESPONSE_BYTES = 32 * 1024 * 1024;
const READ_RPC_TIMEOUT_MS = 30_000;
// Node module operations may wait up to 60 seconds for a committed receipt.
const SIGNED_RPC_TIMEOUT_MS = 90_000;

const RPC_URL = (process.env.NUSA_RPC_URL || "http://127.0.0.1:8545").replace(/\/$/, "");
let CHAIN_ID;
try { CHAIN_ID = parseChainId(process.env.NUSA_CHAIN_ID); }
catch (e) { console.error(`error: ${e.message}`); process.exit(1); }
const DEFAULT_KEYFILE = process.env.NUSA_KEYFILE || "nusa-wallet-key.json";
let RPC_API_KEY = process.env.RPC_API_KEY || "";
let localHybrid = null;

function fail(msg) { console.error(`error: ${msg}`); process.exit(1); }

// Preserve a configured RPC reverse-proxy prefix, but never allow a
// signing path to change the origin or silently normalize its signed bytes.
function directModuleUrl(pathName) {
  assertDirectModulePath(pathName);
  let base, target;
  try {
    base = new URL(RPC_URL);
    target = new URL(RPC_URL + pathName);
  } catch {
    throw new Error("invalid signed module RPC URL");
  }
  const prefix = base.pathname.replace(/\/$/, "");
  if (!["http:", "https:"].includes(base.protocol) || base.username || base.password ||
      base.search || base.hash || target.origin !== base.origin || target.username ||
      target.password || target.search || target.hash || target.pathname !== prefix + pathName) {
    throw new Error("signed module path must stay on the configured RPC origin and prefix");
  }
  return target;
}

// Parse the complete command before keyfile access or any RPC. Never
// silently choose the last value, ignore a typo, or treat missing data
// as a truthy option during a signing or recovery action.
const IDENTITY_OPTIONS = ["key", "keyfile", "hybrid-backup", "pq-pubkey", "pq-scheme", "pq-sign-cmd"];
const SCHEMAS = Object.freeze({
  "create": { values: ["words", "account", "out"], flags: ["force", "plaintext", "no-mnemonic"] },
  "import-mnemonic": { values: ["mnemonic", "account", "out"], flags: ["force", "plaintext"] },
  "import": { values: ["key", "out"], flags: ["force", "plaintext"] },
  "migrate": { values: ["keyfile", "out"], flags: ["force"] },
  "address": { values: IDENTITY_OPTIONS },
  "balance": { values: [...IDENTITY_OPTIONS, "address"] },
  "faucet": { values: [...IDENTITY_OPTIONS, "amount"] },
  "send": { values: [...IDENTITY_OPTIONS, "to", "amount", "fee", "memo", "sequence"], flags: ["wait"], required: ["to", "amount"] },
  "token-create": { values: [...IDENTITY_OPTIONS, "name", "symbol", "supply", "type", "nonce"], required: ["name", "symbol", "supply"] },
  "token-transfer": { values: [...IDENTITY_OPTIONS, "token", "to", "amount", "nonce"], required: ["token", "to", "amount"] },
  "token-balance": { values: [...IDENTITY_OPTIONS, "token", "address"], required: ["token"] },
  "module": { values: [...IDENTITY_OPTIONS, "path", "body", "nonce"], required: ["path", "body"] },
  "tx": { values: ["hash"], required: ["hash"] },
  "latest": { values: [] },
});
function parseArgs(command, argv) {
  if (argv.length === 1 && ["--help", "-h"].includes(argv[0])) return { help: true };
  if (!Object.hasOwn(SCHEMAS, command)) fail("unknown command; use --help");
  const schema = SCHEMAS[command], opts = Object.create(null);
  const values = new Set(schema.values), flags = new Set(schema.flags || []);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("--")) fail("unexpected positional argument");
    const eq = arg.indexOf("=");
    const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
    if (!values.has(name) && !flags.has(name)) fail("unsupported option for this command; use --help");
    if (Object.hasOwn(opts, name)) fail(`duplicate --${name}`);
    if (flags.has(name)) {
      if (eq >= 0) fail(`--${name} is a bare flag, not a value option`);
      opts[name] = true;
    } else {
      const value = eq >= 0 ? arg.slice(eq + 1) :
        i + 1 < argv.length && !argv[i + 1].startsWith("--") ? argv[++i] : undefined;
      if (typeof value !== "string" || (name !== "memo" && !value.trim())) {
        fail(`--${name} requires a nonempty value`);
      }
      opts[name] = value;
    }
  }
  for (const name of schema.required || []) {
    if (!Object.hasOwn(opts, name)) fail(`--${name} is required`);
  }
  if (opts.key !== undefined && opts.keyfile !== undefined) fail("choose either --key or --keyfile");
  if (opts.address !== undefined && IDENTITY_OPTIONS.some(k => opts[k] !== undefined)) {
    fail("choose a public address or a signing identity, not both");
  }
  if (command === "create" && opts["no-mnemonic"] && (opts.words !== undefined || opts.account !== undefined)) {
    fail("--no-mnemonic conflicts with --words or --account");
  }
  for (const name of ["amount", "fee", "supply"]) {
    if (opts[name] !== undefined) amountArg(opts[name],name);
  }
  if (opts.nonce !== undefined) decimalArg(opts.nonce,"nonce",(1n<<64n)-1n);
  if (opts.sequence !== undefined) decimalArg(opts.sequence,"sequence",BigInt(Number.MAX_SAFE_INTEGER));
  if (opts.account !== undefined) accountArg(opts);
  if (opts.words !== undefined && !["12","24"].includes(opts.words)) fail("--words must be 12 or 24");
  if (command === "module") {
    try { directModuleUrl(opts.path); } catch (e) { fail(e.message); }
  }
  if (opts.body !== undefined) {
    // Preflight raw JSON without re-serializing it or losing u128 decimal
    // precision. Duplicate members and malformed JSON never get signed.
    try { if (!isObject(parseUniqueRpcJson(opts.body))) throw new Error(); }
    catch { fail("--body must be an unambiguous JSON object"); }
  }
  return { opts };
}

// ------------------------------------------------------------- password
// No-echo prompt on the TTY (raw mode, stdlib only). Prompt goes to
// stderr so stdout stays machine-readable JSON.
function promptPassword(label) {
  return new Promise((resolve, reject) => {
    const input = process.stdin;
    // Raw mode (echo off) BEFORE printing the prompt, so there is no
    // window where typed password characters can be echoed.
    input.setRawMode(true);
    input.resume();
    process.stderr.write(label);
    input.setEncoding("utf8");
    let value = "";
    const cleanup = () => {
      input.setRawMode(false);
      input.pause();
      input.removeListener("data", onData);
      process.stderr.write("\n");
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") { cleanup(); resolve(value); return; }
        if (ch === "\u0003") { // Ctrl-C
          cleanup();
          reject(new Error("interrupted"));
          return;
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else if (ch >= " ") value += ch;
      }
    };
    input.on("data", onData);
  });
}

let cachedPassword = null;
// Password from NUSA_WALLET_PASSWORD (automation; note env vars are
// visible to other processes of the same user — prefer the prompt
// interactively) or a no-echo prompt. confirm=true asks twice, for
// newly set passwords (create/import/migrate).
async function getPassword({ confirm = false, label = "Keyfile password: " } = {}) {
  const fromEnv = process.env.NUSA_WALLET_PASSWORD;
  if (fromEnv) {
    if (confirm && fromEnv.length < 8) {
      console.error("warning: password is shorter than 8 characters — a longer passphrase is strongly recommended");
    }
    return fromEnv;
  }
  if (cachedPassword !== null && !confirm) return cachedPassword;
  if (!process.stdin.isTTY) {
    fail("a keyfile password is required but stdin is not a terminal — " +
      "set NUSA_WALLET_PASSWORD or run interactively");
  }
  const password = await promptPassword(label);
  if (!password) fail("password must not be empty");
  if (confirm) {
    if (password.length < 8) {
      console.error("warning: password is shorter than 8 characters — a longer passphrase is strongly recommended");
    }
    const again = await promptPassword("Repeat password: ");
    if (again !== password) fail("passwords do not match — nothing was written");
  }
  cachedPassword = password;
  return password;
}

// ------------------------------------------------------------- keyfiles
const MAX_LOCAL_KEYFILE_BYTES = 64 * 1024;
// JSON.parse accepts duplicate names (last wins), whereas Go may merge
// nested fields and match schema names by case. Validate the JSON first,
// then scan complete string tokens so escaped aliases are detected too.
function parseUniqueKeyfileJSON(text) {
  const data = JSON.parse(text);
  const stack = [];
  const foldName = name => name.replace(/[A-Z\u212A\u017F]/g, c =>
    c === "\u212A" ? "k" : c === "\u017F" ? "s" : c.toLowerCase());
  const tokens = /"(?:[^"\\]|\\[\s\S])*"\s*:|"(?:[^"\\]|\\[\s\S])*"|[{}\[\]]/g;
  for (const [token] of text.matchAll(tokens)) {
    if (token === "{" || token === "[") {
      if (stack.length >= 64) throw new Error("keyfile JSON nesting limit exceeded");
      stack.push(token === "{" ? new Set() : null);
    } else if (token === "}" || token === "]") {
      stack.pop();
    } else if (token.endsWith(":")) {
      const key = foldName(JSON.parse(token.slice(0, -1)));
      const members = stack.at(-1);
      if (!members || members.has(key)) throw new Error("duplicate or case-alias keyfile JSON member");
      members.add(key);
    }
  }
  return data;
}
function readKeyfileData(file) {
  let fd, bytes;
  try {
    const initial = fs.lstatSync(file);
    if (!initial.isFile() || initial.isSymbolicLink() ||
        initial.size < 1 || initial.size > MAX_LOCAL_KEYFILE_BYTES) {
      throw new Error("keyfile input must be a bounded regular file");
    }
    // Nonblocking/no-follow where available; the path and opened descriptor
    // must still identify the same regular file on all platforms.
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) |
      (fs.constants.O_NONBLOCK ?? 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.dev !== initial.dev || st.ino !== initial.ino ||
        st.size !== initial.size || st.mtimeMs !== initial.mtimeMs || st.ctimeMs !== initial.ctimeMs || st.size < 1 || st.size > MAX_LOCAL_KEYFILE_BYTES) {
      throw new Error("keyfile input changed before read");
    }
    bytes = Buffer.alloc(st.size + 1);
    let len = 0;
    while (len < bytes.length) {
      const got = fs.readSync(fd, bytes, len, bytes.length - len, null);
      if (!got) break;
      len += got;
    }
    const after = fs.fstatSync(fd);
    if (len !== st.size || after.size !== st.size || after.mtimeMs !== st.mtimeMs ||
        after.ctimeMs !== st.ctimeMs) throw new Error("keyfile input changed while reading");
    return parseUniqueKeyfileJSON(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, len)));
  } catch {
    throw new Error("cannot read keyfile input — expected a bounded regular UTF-8 JSON file; existing files preserved");
  } finally {
    bytes?.fill(0);
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// Write a private, exclusively created temp file in a trusted directory.
// Atomic hard-link creation gives no-overwrite behavior even if another
// process creates the destination after the initial check. An explicitly
// requested replacement (or in-place migration) uses atomic rename.
function writeKeyfileAtomic(file, data, { force = false } = {}) {
  const target = path.resolve(file);
  const parent = path.dirname(target);
  function checkDestination() {
    let st;
    try { st = fs.lstatSync(target); }
    catch (e) { if (e.code === "ENOENT") return; throw e; }
    if (!force || !st.isFile() || st.isSymbolicLink()) {
      throw new Error("keyfile path already exists or is not a regular file; existing files preserved");
    }
  }
  let tempDir;
  let tmp;
  try {
    checkDestination();
    tempDir = fs.mkdtempSync(path.join(parent, ".nusa-keyfile-"));
    tmp = path.join(tempDir, "keyfile");
    const fd = fs.openSync(tmp, "wx", 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(data, null, 2) + "\n", "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (force) {
      checkDestination();
      fs.renameSync(tmp, target);
    } else {
      fs.linkSync(tmp, target); // fails if any destination entry exists
    }
  } catch (e) {
    throw new Error(`cannot write keyfile ${file}: ${e.message}`);
  } finally {
    // Never remove paths outside the private temp directory or the
    // destination. Do not follow a predictable, externally planted tmp.
    if (tmp) { try { fs.unlinkSync(tmp); } catch { /* absent */ } }
    if (tempDir) { try { fs.rmdirSync(tempDir); } catch { /* nonempty or absent */ } }
  }
}

async function saveKeyfile(file, kp, opts) {
  if (fs.existsSync(file) && opts.force !== true) {
    fail(`keyfile already exists: ${file} (use --force to overwrite — the old key would be lost)`);
  }
  if (opts.plaintext === true) {
    console.error("WARNING: --plaintext writes the private key UNENCRYPTED. " +
      "Anyone who reads this file controls the funds. Local dev only; " +
      "run \"migrate\" to encrypt it later.");
    writeKeyfileAtomic(file, plaintextKeyfile(kp), { force: opts.force === true });
    return { encrypted: false };
  }
  const password = await getPassword({ confirm: true, label: "New keyfile password: " });
  writeKeyfileAtomic(file, encryptKeyfile(kp, password), { force: opts.force === true });
  return { encrypted: true };
}

function keypairFromInlineKey(opts) {
  const hex = String(opts.key).trim().replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) fail("--key must be 32 bytes hex");
  return keypairFromSeed(Buffer.from(hex, "hex"));
}

// Full keypair for signing commands; decrypts v2 keyfiles in memory.
async function loadKeypair(opts) {
  if (localHybrid) return localHybrid.keypair;
  if (opts.key) return keypairFromInlineKey(opts);
  const file = opts.keyfile || DEFAULT_KEYFILE;
  const data = readKeyfileData(file);
  try {
    const password = isEncryptedKeyfile(data) ? await getPassword() : undefined;
    return keypairFromKeyfile(data, password);
  } catch (e) { fail(e.message); }
}

// Address/pubkey only, no decryption (read-only commands).
function loadIdentity(opts) {
  if (localHybrid) return { address: localHybrid.address,
    publicKeyHex: "0x" + localHybrid.keypair.publicKeyBytes.toString("hex"), encrypted: false };
  if (opts.key) {
    const kp = keypairFromInlineKey(opts);
    return { address: kp.address,
             publicKeyHex: "0x" + kp.publicKeyBytes.toString("hex"),
             encrypted: false };
  }
  const file = opts.keyfile || DEFAULT_KEYFILE;
  try { return keyfileIdentity(readKeyfileData(file)); }
  catch (e) { fail(e.message); }
}

async function rpc(method, params) {
  let res;
  let envelope;
  try {
    const headers = { "content-type": "application/json", "accept-encoding": "identity" };
    if (RPC_API_KEY) headers["x-api-key"] = RPC_API_KEY;
    res = await fetch(RPC_URL + "/", {
      redirect: "error",
      signal: AbortSignal.timeout(READ_RPC_TIMEOUT_MS),
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", method, params, id: 1 }),
    });
    envelope = parseJsonRpcEnvelope(await boundedResponseJson(res, MAX_RPC_RESPONSE_BYTES), 1);
  } catch (e) { fail(`RPC response refused: ${e.cause?.code || e.message}`); }
  if (envelope.error) fail(`${method}: ${envelope.error.message}`);
  if (!res.ok) fail(`node RPC HTTP ${res.status}`);
  return envelope.result;
}

// Batch 49: verify the node's chain id once per process before any
// signing/broadcast (and before trusting read results). A wallet
// configured for mainnet pointed at a testnet node (or the reverse)
// must fail closed, not sign and hope.
let chainVerified = false;
async function verifyNodeChain() {
  if (chainVerified) return;
  const reported = await rpc("eth_chainId", []);
  try { assertNodeChainId(reported, CHAIN_ID); }
  catch (e) { fail(e.message); }
  chainVerified = true;
}

function optionalPqSigner(opts) {
  if (localHybrid) return localHybrid.pqSigner;
  const pqPubHex = opts["pq-pubkey"] || process.env.NUSA_PQ_PUBKEY;
  const pqSignCmd = opts["pq-sign-cmd"] || process.env.NUSA_PQ_SIGN_CMD;
  if (!pqPubHex && !pqSignCmd) {
    if (opts["pq-scheme"] !== undefined || opts["pq-pubkey"] !== undefined ||
        opts["pq-sign-cmd"] !== undefined || process.env.NUSA_PQ_SCHEME !== undefined ||
        process.env.NUSA_PQ_PRIVKEY !== undefined || process.env.NUSA_PQ_PUBKEY !== undefined ||
        process.env.NUSA_PQ_SIGN_CMD !== undefined ||
        (process.env.NUSA_SIG_ALG !== undefined && process.env.NUSA_SIG_ALG !== "ed25519")) {
      fail("incomplete PQ signer; refusing classical fallback");
    }
    return null;
  }
  if ((opts["pq-scheme"] || process.env.NUSA_PQ_SCHEME) !== "ml-dsa-44") fail("set --pq-scheme ml-dsa-44 (legacy Dilithium retired)");
  if (!pqPubHex || !pqSignCmd) {
    fail("both --pq-pubkey (or NUSA_PQ_PUBKEY) and --pq-sign-cmd (or NUSA_PQ_SIGN_CMD) are required for hybrid PQ mode");
  }
  const cleanHex = String(pqPubHex).trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length % 2 !== 0) {
    fail("invalid PQ public key hex");
  }
  const publicKeyBytes = Buffer.from(cleanHex, "hex");
  if (publicKeyBytes.length !== 1312) fail("ML-DSA-44 public key must be 1312 bytes");
  const sign = (msgBuf) => invokeExternalMldsa44(pqSignCmd, msgBuf);
  return { scheme: "ml-dsa-44", publicKeyBytes, sign };
}

function effectiveSignerAddress(kp, opts) {
  if (localHybrid) return localHybrid.address;
  const pqPubHex = opts["pq-pubkey"] || process.env.NUSA_PQ_PUBKEY;
  if (!pqPubHex) {
    if (opts["pq-sign-cmd"] !== undefined || opts["pq-pubkey"] !== undefined ||
        opts["pq-scheme"] !== undefined || process.env.NUSA_PQ_SIGN_CMD !== undefined ||
        process.env.NUSA_PQ_SCHEME !== undefined || process.env.NUSA_PQ_PUBKEY !== undefined ||
        process.env.NUSA_PQ_PRIVKEY !== undefined ||
        (process.env.NUSA_SIG_ALG !== undefined && process.env.NUSA_SIG_ALG !== "ed25519")) {
      fail("incomplete PQ identity; refusing classical fallback");
    }
    return kp.address;
  }
  if ((opts["pq-scheme"] || process.env.NUSA_PQ_SCHEME) !== "ml-dsa-44") fail("set --pq-scheme ml-dsa-44");
  const cleanHex = String(pqPubHex).trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length % 2 !== 0) {
    fail("invalid PQ public key hex");
  }
  return addressFromHybridPubkeys(kp.publicKeyBytes, Buffer.from(cleanHex, "hex"));
}

async function signedModulePost(kp, pathName, bodyObj, opts) {
  const target = directModuleUrl(pathName);
  await verifyNodeChain();
  const body = typeof bodyObj === "string" ? bodyObj : stringifyWithBigInt(bodyObj);
  const nonce = opts.nonce !== undefined ? BigInt(opts.nonce)
    : BigInt(Date.now()) * 1000n + BigInt(Math.floor(Math.random() * 1000));
  const timestamp = Math.floor(Date.now() / 1000);
  const pq = optionalPqSigner(opts);
  const headerOpts = pq
    ? { chainId: CHAIN_ID, pqPubkey: pq.publicKeyBytes, pqSign: pq.sign, pqScheme: pq.scheme }
    : { chainId: CHAIN_ID };
  const headers = signedModuleHeaders(kp, pathName, body, nonce.toString(), timestamp, headerOpts);
  if (RPC_API_KEY) headers["x-api-key"] = RPC_API_KEY;
  let res;
  try {
    res = await fetch(target, {
      // Signed request headers and nonce belong to this configured node.
      redirect: "error",
      signal: AbortSignal.timeout(SIGNED_RPC_TIMEOUT_MS),
      method: "POST",
      headers: { "content-type": "application/json", "accept-encoding": "identity", ...headers },
      body,
    });
    const parsed = await boundedResponseJson(res, MAX_RPC_RESPONSE_BYTES);
    console.log(JSON.stringify({ http_status: res.status, response: parsed }, null, 2));
    if (res.status !== 200 || !isObject(parsed) || (Object.hasOwn(parsed, "success") && parsed.success !== true) ||
        (parsed.error !== undefined && parsed.error !== null) ||
        (parsed.pending !== undefined && parsed.pending !== false)) process.exit(1);
    return parsed;
  } catch (e) { fail(`signed RPC outcome unconfirmed: ${e.cause?.code || e.message}`); }
}

function walletAddress(opts) {
  const id = loadIdentity(opts);
  if (localHybrid) return localHybrid.address;
  return effectiveSignerAddress({
    address: id.address,
    publicKeyBytes: Buffer.from(id.publicKeyHex.replace(/^0x/i, ""), "hex"),
  }, opts);
}

function print(obj) { console.log(JSON.stringify(obj, null, 2)); }
function decimalArg(value, label, maximum) {
  if (typeof value !== "string" || !/^\d+$/.test(value) || value.length > 40) {
    fail(`--${label} must be a non-negative decimal integer`);
  }
  const n = BigInt(value);
  if (n > maximum) fail(`--${label} exceeds the supported integer range`);
  return n;
}
function amountArg(value, label) {
  return decimalArg(value, label, (1n << 128n) - 1n);
}

// ------------------------------------------------------------- mnemonic
function accountArg(opts) {
  if (opts.account === undefined) return 0;
  return Number(decimalArg(opts.account, "account", (1n << 31n) - 1n));
}

// Optional BIP39 passphrase ("25th word") from env only — never a CLI
// flag, so it cannot land in shell history via this wallet's usage.
// It is NOT the keyfile password; see README. Warn when set, because
// recovery without the exact passphrase derives a different address.
function mnemonicPassphrase() {
  const passphrase = process.env.NUSA_MNEMONIC_PASSPHRASE || "";
  if (passphrase) {
    console.error("warning: NUSA_MNEMONIC_PASSPHRASE is set — this BIP39 passphrase " +
      "is required (with the mnemonic) to recover this exact address. " +
      "It is separate from the keyfile password; the mnemonic checksum cannot detect a wrong passphrase.");
  }
  return passphrase;
}

// Mnemonic display goes to stderr, numbered, never into the stdout
// JSON — so piping/logging stdout cannot capture the secret.
function displayMnemonic(mnemonic) {
  const words = mnemonic.split(" ");
  console.error("");
  console.error(`=== BACK UP THIS ${words.length}-WORD RECOVERY MNEMONIC ===`);
  words.forEach((word, i) => {
    console.error(`  ${String(i + 1).padStart(2)}. ${word}`);
  });
  console.error("Write it down offline (paper/metal), in order. Anyone with " +
    "these words controls the funds — never photograph, email, or paste " +
    "them into a website/chat. It is shown once and is NOT stored in " +
    "the keyfile. Losing both the mnemonic and the keyfile+password " +
    "means losing the funds; there is no recovery service.");
  console.error("==================================================");
  console.error("");
}

async function promptMnemonic() {
  if (!process.stdin.isTTY) {
    fail("a mnemonic is required but stdin is not a terminal — " +
      "set NUSA_MNEMONIC or run interactively (prefer the prompt: " +
      "--mnemonic and env vars can leak via shell history / process lists)");
  }
  return promptPassword("Enter BIP39 mnemonic (hidden): ");
}

// A saved help transcript must not expose credentials or proxy tokens from
// the configured endpoint. This is display-only; RPC_URL is unchanged.
function rpcHelpOrigin(url) {
  try {
    const parsed = new URL(url);
    return ["http:", "https:"].includes(parsed.protocol) ? parsed.origin : "configured node";
  } catch { return "configured node"; }
}

const HELP = `ZaraX CLI wallet — private key stays local, only signatures are sent.
Node RPC origin: ${rpcHelpOrigin(RPC_URL)} (env NUSA_RPC_URL), chain_id ${CHAIN_ID} (env NUSA_CHAIN_ID)
Amounts are raw non-negative decimal integer units, as reported by the RPC.
Duplicate/unknown options, missing values and conflicting identities are rejected.
Boolean options are bare flags; <command> --help never generates or signs anything.
Keyfiles are encrypted by default (scrypt + AES-256-GCM). Password:
env NUSA_WALLET_PASSWORD, or a no-echo prompt. Signing commands decrypt
in memory; address/balance/faucet/token-balance need no password.

Hybrid v4 test-only local recovery: add --hybrid-backup FILE to address,
balance, faucet, send, token-create, token-transfer, token-balance, or module.
Requires native ML-DSA-44 Node 24+ and an owner-only Rust backup; no fallback.
The file remains plaintext, unchanged; no keyfile/other PQ configuration.

Commands:
  create [--words 12|24] [--account N] [--out FILE] [--force] [--plaintext]
                                         generate a BIP39 mnemonic (default 24 words, shown once
                                         on stderr — back it up offline), derive the key
                                         (m/44'/1313376900'/account'/0'), save encrypted keyfile
                                         (default ${DEFAULT_KEYFILE}); mnemonic is not stored
  create --no-mnemonic [--out FILE] ...  legacy random-seed wallet, no mnemonic backup
  import-mnemonic [--account N] [--out FILE] [--force] [--plaintext]
                                         recover from a BIP39 mnemonic (checksum validated).
                                         Prompted interactively, or env NUSA_MNEMONIC, or
                                         --mnemonic "..." (leaks via shell history — avoid).
                                         Optional BIP39 passphrase: env NUSA_MNEMONIC_PASSPHRASE
                                         (not the keyfile password; wrong passphrase = other address)
  import [--key HEX] [--out FILE] [--force] [--plaintext]
                                         import an existing 32-byte Ed25519 seed (hex)
  migrate [--keyfile FILE] [--out FILE] [--force]
                                         convert a plaintext v1 keyfile to encrypted v2 (in place by default)
  address [--keyfile FILE|--key HEX]     show address + public key (no network, no password)
  balance [--address ADDR|--keyfile F]   show balance + sequence
  faucet [--amount N] [--keyfile F]      dev faucet claim (node needs FAUCET_ENABLED=true)
  send --to ADDR --amount N [--fee N] [--memo TEXT] [--wait] [--keyfile F]
                                         sign + broadcast a native transfer
  token-create --name X --symbol Y --supply N [--type ERC20] [--keyfile F]
  token-transfer --token ADDR --to ADDR --amount N [--keyfile F]
  token-balance --token ADDR [--address ADDR|--keyfile F]
  module --path /token/transfer --body '{"from":...}' [--keyfile F]
                                         generic signed module POST (phase 3 envelope)
  tx --hash 0x...                        look up a transaction
  latest                                 latest block from the node
`;

// Honor the operator's local PQ policy before opening classical keyfiles,
// prompting for secrets, or contacting the node. This is not discovery
// of the remote node's actual policy. Public address-only reads need no signer.
function preflightPqPolicy(command, opts) {
  const policy = (process.env.NUSA_REQUIRE_PQ ?? "false").trim().toLowerCase();
  if (policy !== "true" && policy !== "false") fail("invalid local PQ policy; expected true or false");
  const required = policy === "true";
  const hybridEnv = ["NUSA_PQ_PUBKEY", "NUSA_PQ_PRIVKEY", "NUSA_PQ_SCHEME",
    "NUSA_PQ_SIGN_CMD", "NUSA_HYBRID_ADDRESS", "NUSA_HYBRID_BACKUP"];
  const hybridFlags = ["hybrid-backup", "pq-pubkey", "pq-scheme", "pq-sign-cmd"];
  const hybridConfigured = hybridEnv.some(k => process.env[k] !== undefined) ||
    hybridFlags.some(k => opts[k] !== undefined) ||
    (process.env.NUSA_SIG_ALG !== undefined && process.env.NUSA_SIG_ALG !== "ed25519");
  if (["create", "import", "import-mnemonic", "migrate"].includes(command)) {
    if (required || hybridConfigured) {
      fail("PQ-required or hybrid configuration cannot create, import or migrate a classical keyfile; preserve existing backups");
    }
    return;
  }
  const signing = ["send", "token-create", "token-transfer", "module"].includes(command);
  const identity = signing || command === "address" || command === "faucet" ||
    (["balance", "token-balance"].includes(command) && opts.address === undefined);
  if (!identity) return;
  if (opts["hybrid-backup"] !== undefined) return; // strict backup loader below
  if (process.env.NUSA_HYBRID_ADDRESS !== undefined || process.env.NUSA_HYBRID_BACKUP !== undefined) {
    fail("explicitly select --hybrid-backup for hybrid identity; refusing classical fallback");
  }
  if (required) {
    const pqPub = opts["pq-pubkey"] || process.env.NUSA_PQ_PUBKEY;
    const pqScheme = opts["pq-scheme"] || process.env.NUSA_PQ_SCHEME;
    const pqSign = opts["pq-sign-cmd"] || process.env.NUSA_PQ_SIGN_CMD;
    const pubHex = typeof pqPub === "string" ? pqPub.trim().replace(/^0x/i, "") : "";
    if ((process.env.NUSA_SIG_ALG !== undefined && process.env.NUSA_SIG_ALG !== "ml-dsa-44") ||
        process.env.NUSA_PQ_PRIVKEY !== undefined ||
        pqScheme !== "ml-dsa-44" || !/^[0-9a-fA-F]{2624}$/.test(pubHex) ||
        (signing && (typeof pqSign !== "string" || !pqSign.trim()))) {
      fail("PQ-required identity needs an explicit ML-DSA-44 configuration or --hybrid-backup; refusing classical fallback");
    }
  }
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h" || command === "help") {
    if (rest.length) fail("help does not take command options");
    console.log(HELP); return;
  }
  const { opts, help } = parseArgs(command, rest);
  if (help) { console.log(HELP); return; }

  preflightPqPolicy(command, opts);
  if (opts["hybrid-backup"] !== undefined) {
    if (!["address", "balance", "faucet", "send", "token-create", "token-transfer",
           "token-balance", "module"].includes(command)) fail("hybrid backup not applicable to this command");
    if (["key", "keyfile", "address", "pq-pubkey", "pq-scheme", "pq-sign-cmd"].some(k => opts[k] !== undefined) ||
        ["NUSA_KEYFILE", "NUSA_PQ_PUBKEY", "NUSA_PQ_PRIVKEY", "NUSA_PQ_SCHEME", "NUSA_PQ_SIGN_CMD",
         "NUSA_SIG_ALG", "NUSA_PRIVKEY", "NUSA_HYBRID_ADDRESS", "NUSA_HYBRID_BACKUP"].some(k => process.env[k] !== undefined)) {
      fail("hybrid backup must be selected without other key/PQ/address configuration");
    }
    localHybrid = loadRustHybridBackup(opts["hybrid-backup"]);
  }

  switch (command) {
    case "create": {
      const file = opts.out || DEFAULT_KEYFILE;
      // Fail before generating/displaying a mnemonic if the keyfile
      // cannot be written — a shown-but-unsaved phrase invites backing
      // up a wallet that was never created.
      if (fs.existsSync(file) && opts.force !== true) {
        fail(`keyfile already exists: ${file} (use --force to overwrite — the old key would be lost)`);
      }
      if (opts["no-mnemonic"] === true) {
        const kp = generateKeypair();
        const { encrypted } = await saveKeyfile(file, kp, opts);
        print({ address: kp.address, public_key: "0x" + kp.publicKeyBytes.toString("hex"),
                keyfile: path.resolve(file), encrypted, mnemonic: null,
                note: encrypted
                  ? "random-seed wallet, NO mnemonic backup: private key saved ONLY in the encrypted keyfile (mode 0600). Back up file + password separately; no password recovery."
                  : "random-seed wallet, NO mnemonic backup: private key saved ONLY in the keyfile (mode 0600, PLAINTEXT). Back it up; never commit/share it." });
        break;
      }
      const words = opts.words === undefined ? 24 : Number(opts.words);
      if (words !== 12 && words !== 24) fail("--words must be 12 or 24");
      const account = accountArg(opts);
      const mnemonic = generateMnemonic(words);
      const kp = keypairFromMnemonic(mnemonic,
        { passphrase: mnemonicPassphrase(), account });
      const { encrypted } = await saveKeyfile(file, kp, opts);
      displayMnemonic(mnemonic);
      print({ address: kp.address, public_key: "0x" + kp.publicKeyBytes.toString("hex"),
              keyfile: path.resolve(file), encrypted,
              mnemonic_words: words, account,
              derivation_path: nusaDerivationPath(account),
              note: "mnemonic shown once on stderr and NOT stored in the keyfile. " +
                (encrypted
                  ? "Recover with mnemonic (+passphrase if set) or keyfile + password."
                  : "Keyfile is PLAINTEXT — anyone reading it controls the funds; mnemonic also recovers the wallet.") });
      break;
    }
    case "import-mnemonic": {
      const file = opts.out || DEFAULT_KEYFILE;
      if (fs.existsSync(file) && opts.force !== true) {
        fail(`keyfile already exists: ${file} (use --force to overwrite — the old key would be lost)`);
      }
      let mnemonic = opts.mnemonic || process.env.NUSA_MNEMONIC;
      if (opts.mnemonic) {
        console.error("warning: --mnemonic can leak via shell history / process lists — " +
          "prefer the interactive prompt. Clear your shell history if this phrase holds funds.");
      }
      if (!mnemonic) mnemonic = await promptMnemonic();
      const account = accountArg(opts);
      let kp;
      try {
        // Validates wordlist + checksum before any password prompt or
        // file write; a typo'd phrase never creates a keyfile.
        kp = keypairFromMnemonic(mnemonic,
          { passphrase: mnemonicPassphrase(), account });
      } catch (e) { fail(e.message); }
      const { encrypted } = await saveKeyfile(file, kp, opts);
      print({ address: kp.address, public_key: "0x" + kp.publicKeyBytes.toString("hex"),
              keyfile: path.resolve(file), encrypted,
              mnemonic_words: normalizeMnemonic(mnemonic).length, account,
              derivation_path: nusaDerivationPath(account),
              note: "mnemonic was not stored in the keyfile and is not echoed back. " +
                "Keep your offline backup; recovery needs the same mnemonic" +
                (process.env.NUSA_MNEMONIC_PASSPHRASE ? ", passphrase" : "") +
                " and account index." });
      break;
    }
    case "import": {
      const file = opts.out || DEFAULT_KEYFILE;
      if (fs.existsSync(file) && opts.force !== true) {
        fail(`keyfile already exists: ${file} (use --force to overwrite — the old key would be lost)`);
      }
      let seed = opts.key;
      if (seed) {
        console.error("warning: --key can leak via shell history / process lists; prefer the hidden import prompt");
      } else {
        if (!process.stdin.isTTY) fail("import requires a terminal for hidden key entry (or explicit --key for legacy automation)");
        seed = await promptPassword("Enter 32-byte hex seed (hidden): ");
      }
      const kp = keypairFromInlineKey({ key: seed });
      const { encrypted } = await saveKeyfile(file, kp, opts);
      print({ address: kp.address, public_key: "0x" + kp.publicKeyBytes.toString("hex"),
              keyfile: path.resolve(file), encrypted });
      break;
    }
    case "migrate": {
      const file = opts.keyfile || DEFAULT_KEYFILE;
      const out = opts.out || file;
      const data = readKeyfileData(file);
      if (isEncryptedKeyfile(data)) {
        print({ address: data.address, keyfile: path.resolve(file),
                encrypted: true, note: "already an encrypted v2 keyfile — nothing to do" });
        break;
      }
      let kp;
      try { kp = keypairFromKeyfile(data); } catch (e) { fail(e.message); }
      if (out !== file && fs.existsSync(out) && opts.force !== true) {
        fail(`output already exists: ${out} (use --force to overwrite)`);
      }
      const password = await getPassword({ confirm: true, label: "New keyfile password: " });
      const encrypted = encryptKeyfile(kp, password);
      // Verify before overwriting anything: the encrypted file must
      // decrypt back to the exact same key/address.
      const check = decryptKeyfile(encrypted, password);
      if (check.address !== kp.address || !check.seed.equals(kp.seed)) {
        fail("migration verification failed — original keyfile left untouched");
      }
      const inPlace = path.resolve(out) === path.resolve(file);
      writeKeyfileAtomic(out, encrypted, { force: inPlace || opts.force === true });
      print({ address: kp.address, keyfile: path.resolve(out), encrypted: true,
              migrated_from: path.resolve(file),
              note: "address unchanged. Protect any plaintext backups; remove them only after recovery is verified and you explicitly decide to do so." });
      break;
    }
    case "address": {
      if (localHybrid) {
        print({ address: localHybrid.address, ed25519_address: localHybrid.ed25519Address,
          public_key: "0x" + localHybrid.keypair.publicKeyBytes.toString("hex"),
          pq_public_key: "0x" + localHybrid.pqSigner.publicKeyBytes.toString("hex"),
          encrypted: false, mode: "hybrid-pq-v4-mldsa44-local-backup",
          note: "existing owner-only plaintext backup, not an encrypted wallet; retain offline" });
        break;
      }
      const id = loadIdentity(opts);
      const pqPubHex = opts["pq-pubkey"] || process.env.NUSA_PQ_PUBKEY;
      const edBytes = Buffer.from(id.publicKeyHex.replace(/^0x/i, ""), "hex");
      const effectiveAddress = effectiveSignerAddress({address: id.address, publicKeyBytes: edBytes}, opts);
      if (pqPubHex) {
        const pqBytes = Buffer.from(String(pqPubHex).trim().replace(/^0x/i, ""), "hex");
        print({
          address: effectiveAddress,
          ed25519_address: id.address,
          public_key: id.publicKeyHex,
          pq_public_key: "0x" + pqBytes.toString("hex"),
          encrypted: id.encrypted,
          mode: "hybrid-pq-v4-mldsa44",
        });
      } else {
        print({ address: id.address, public_key: id.publicKeyHex, encrypted: id.encrypted });
      }
      break;
    }
    case "balance": {
      await verifyNodeChain();
      const address = opts.address || walletAddress(opts);
      addressToBytes(address); // validate locally before asking the node
      const [balance, sequence] = await Promise.all([
        rpc("nusa_getBalance", [address]), rpc("nusa_getSequence", [address])]);
      print({ address, balance, sequence });
      break;
    }
    case "faucet": {
      await verifyNodeChain();
      const address = walletAddress(opts);
      const params = opts.amount !== undefined
        ? [address, amountArg(opts.amount, "amount").toString()] : [address];
      print(await rpc("nusa_faucet", params));
      break;
    }
    case "send": {
      const kp = await loadKeypair(opts);
      if (!opts.to) fail("send needs --to <nusa1...>");
      addressToBytes(opts.to);
      const amount = amountArg(opts.amount, "amount");
      const fee = opts.fee !== undefined ? amountArg(opts.fee, "fee") : 1000n;
      const pq = optionalPqSigner(opts);
      const senderAddr = pq
        ? addressFromHybridPubkeys(kp.publicKeyBytes, pq.publicKeyBytes)
        : kp.address;
      await verifyNodeChain();
      const rawSequence = opts.sequence !== undefined ? opts.sequence
        : await rpc("nusa_getSequence", [senderAddr]);
      if ((typeof rawSequence !== "string" && typeof rawSequence !== "number") ||
          !/^\d+$/.test(String(rawSequence)) || !Number.isSafeInteger(Number(rawSequence))) {
        fail("sequence is not a safe non-negative integer");
      }
      const sequence = Number(rawSequence);
      const txParams = {
        to: opts.to, amount, fee, sequence,
        memo: opts.memo ? Buffer.from(String(opts.memo), "utf8") : Buffer.alloc(0),
        chainId: CHAIN_ID,
      };
      const tx = pq ? buildHybridSignedTx(kp, pq, txParams) : buildSignedTx(kp, txParams);
      const result = await rpc("nusa_sendRawTx", [tx.raw]);
      print({ tx_hash: result, from: tx.from, to: tx.to, amount: tx.amount,
              fee: tx.fee, sequence: tx.sequence, chain_id: tx.chainId });
      if (opts.wait) {
        for (let i = 0; i < 60; i++) {
          const row = await rpc("nusa_getTx", [result]);
          if (row) { print({ confirmed: row }); return; }
          await new Promise((r) => setTimeout(r, 500));
        }
        fail(`tx ${result} not in a block after 30s (check node / block production)`);
      }
      break;
    }
    case "token-create": {
      const kp = await loadKeypair(opts);
      if (!opts.name || !opts.symbol || opts.supply === undefined) {
        fail("token-create needs --name, --symbol and --supply");
      }
      // creator is required so the initial supply lands on an address that
      // can actually sign (phase 3); actor check binds signer == creator.
      await signedModulePost(kp, "/token/create", {
        creator: effectiveSignerAddress(kp, opts), name: String(opts.name), symbol: String(opts.symbol),
        total_supply: amountArg(opts.supply, "supply"),
        token_type: String(opts.type || "ERC20"),
      }, opts);
      break;
    }
    case "token-transfer": {
      const kp = await loadKeypair(opts);
      if (!opts.token || !opts.to) fail("token-transfer needs --token <token_address> and --to <nusa1...>");
      await signedModulePost(kp, "/token/transfer", {
        token_address: String(opts.token), from: effectiveSignerAddress(kp, opts), to: String(opts.to),
        amount: amountArg(opts.amount, "amount"),
      }, opts);
      break;
    }
    case "token-balance": {
      await verifyNodeChain();
      if (!opts.token) fail("token-balance needs --token <token_address>");
      const address = opts.address || walletAddress(opts);
      const headers = { "accept-encoding": "identity" };
      if (RPC_API_KEY) headers["x-api-key"] = RPC_API_KEY;
      const res = await fetch(`${RPC_URL}/token/balance/${encodeURIComponent(opts.token)}/${encodeURIComponent(address)}`, {
        redirect: "error", signal: AbortSignal.timeout(READ_RPC_TIMEOUT_MS), headers,
      });
      const parsed = await boundedResponseJson(res, MAX_RPC_RESPONSE_BYTES);
      print({ http_status: res.status, token: opts.token, address, response: parsed });
      if (res.status !== 200 || !isObject(parsed) || (Object.hasOwn(parsed, "success") && parsed.success !== true) ||
          (parsed.error !== undefined && parsed.error !== null)) process.exit(1);
      break;
    }
    case "module": {
      const kp = await loadKeypair(opts);
      if (!opts.path || !opts.body) fail("module needs --path /... and --body '<json>'");
      // Preflight already checked the raw JSON before opening any key.
      // Pass the raw string through: re-serializing a parsed object
      // would round any u128 amount above 2^53 (batch 49).
      await signedModulePost(kp, String(opts.path), String(opts.body), opts);
      break;
    }
    case "tx": {
      await verifyNodeChain();
      if (!opts.hash) fail("tx needs --hash 0x...");
      print(await rpc("nusa_getTx", [String(opts.hash)]));
      break;
    }
    case "latest": {
      await verifyNodeChain();
      print(await rpc("nusa_getLatestBlock", []));
      break;
    }
    default:
      console.error(`unknown command: ${command}\n`);
      console.log(HELP);
      process.exit(1);
  }
}

main().catch((e) => fail(e.message || String(e)));
