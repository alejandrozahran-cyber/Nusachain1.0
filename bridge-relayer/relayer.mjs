#!/usr/bin/env node
// ZaraX Cross-Chain EVM Bridge Relayer (Zero-Dependency Node >= 18 ESM)
//
// Polls an EVM JSON-RPC endpoint for finalized Deposit/Lock logs on
// configured bridge contracts, constructs a committee-signed
// v2 ExternalHeader chain (with EVM state_root & receipts_root),
// builds the Merkle inclusion proof + threshold bridge-claim co-signatures,
// and submits to POST /bridge/deposit on ZaraX.
//
// Safe by default: DRY_RUN=true unless explicitly set DRY_RUN=false.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  DEFAULT_CHAIN_ID,
  keypairFromSeed,
  signBytes,
  signedModuleHeaders,
  parseChainId,
} from "../wallet-app/lib.mjs";

import { boundedResponseJson, isObject } from "../wallet-app/rpc-response.mjs";

const MAX_CHECKPOINT_AGE_BLOCKS = 1024;
const DEFAULT_CONFIRMATIONS = 6;

function sha256Hex(material) {
  return "0x" + crypto.createHash("sha256").update(material, "utf8").digest("hex");
}

function merkleNode(left, right) {
  return sha256Hex(`nusa-ext-node:v1\n${left}\n${right}`);
}

/**
 * Compute canonical v1 or v2 external header hash matching `src/rpc/bridge.rs`.
 */
export function externalHeaderHash(chainId, header) {
  if (header.state_root && header.receipts_root) {
    return sha256Hex(
      `nusa-ext-header:v2\n${chainId}\n${header.height}\n${header.prev_hash}\n` +
        `${header.events_root}\n${header.state_root}\n${header.receipts_root}\n${header.timestamp}`,
    );
  }
  return sha256Hex(
    `nusa-ext-header:v1\n${chainId}\n${header.height}\n${header.prev_hash}\n` +
      `${header.events_root}\n${header.timestamp}`,
  );
}

/**
 * Sign an ExternalHeader with a committee Ed25519 keypair.
 */
export function signExternalHeader(chainId, header, keypair) {
  const hash = externalHeaderHash(chainId, header);
  const message = `nusa-ext-header-sig:v1:${chainId}:${hash}`;
  const sig = signBytes(keypair, Buffer.from(message, "utf8"));
  return {
    pubkey: "0x" + keypair.publicKeyBytes.toString("hex"),
    signature: "0x" + sig.toString("hex"),
  };
}

/**
 * Canonical lock-event leaf matching `src/rpc/bridge.rs`.
 */
export function externalEventLeaf(chainId, event) {
  if (event.asset) {
    return sha256Hex(
      `nusa-ext-leaf:v1\nnusa-ext-lock:v2:${chainId}:${event.event_id}:${event.recipient}:${event.amount}:${event.source_chain}:${event.asset}`,
    );
  }
  return sha256Hex(
    `nusa-ext-leaf:v1\nnusa-ext-lock:v1:${chainId}:${event.event_id}:${event.recipient}:${event.amount}:${event.source_chain}`,
  );
}

export function externalEventsRoot(chainId, events) {
  if (!events || events.length === 0) {
    return sha256Hex("nusa-ext-empty:v1");
  }
  let level = events.map((ev) => externalEventLeaf(chainId, ev));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(merkleNode(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
  }
  return level[0];
}

export function externalMerkleProof(chainId, events, index) {
  if (index < 0 || index >= events.length) {
    throw new Error("merkle proof index out of range");
  }
  let level = events.map((ev) => externalEventLeaf(chainId, ev));
  let idx = index;
  const proof = [];
  while (level.length > 1) {
    if (idx % 2 === 1) {
      proof.push({ hash: level[idx - 1], side: "left" });
    } else if (idx + 1 < level.length) {
      proof.push({ hash: level[idx + 1], side: "right" });
    }
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(merkleNode(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function verifyMerkleProof(chainId, event, proof, eventsRoot) {
  let current = externalEventLeaf(chainId, event);
  for (const step of proof) {
    if (step.side === "left") {
      current = merkleNode(step.hash, current);
    } else if (step.side === "right") {
      current = merkleNode(current, step.hash);
    } else {
      throw new Error(`invalid merkle step side ${step.side}`);
    }
  }
  if (current !== eventsRoot) {
    throw new Error(`merkle root mismatch: expected ${eventsRoot}, got ${current}`);
  }
}

/**
 * Domain-separated v3 bridge claim message matching `src/core/auth.rs`.
 * Batch 23 binds `fromAddress` (the holder debited by an unlock;
 * empty string for mint/deposit) so signatures cannot be replayed
 * with the holder swapped.
 */
export function bridgeClaimMessage(
  action,
  txId,
  claimId,
  recipient,
  fromAddress,
  amount,
  sourceChain,
  chainId = DEFAULT_CHAIN_ID,
) {
  const bLen = (s) => Buffer.byteLength(s, "utf8");
  return (
    `nusa-bridge-claim:v3\n${chainId >>> 0}\n` +
    `${bLen(action)}:${action}\n` +
    `${bLen(txId)}:${txId}\n` +
    `${bLen(claimId)}:${claimId}\n` +
    `${bLen(recipient)}:${recipient}\n` +
    `${bLen(fromAddress)}:${fromAddress}\n` +
    `${BigInt(amount).toString()}\n` +
    `${bLen(sourceChain)}:${sourceChain}\n`
  );
}

export function signBridgeClaim(keypair, params) {
  const msg = bridgeClaimMessage(
    params.action,
    params.txId,
    params.claimId,
    params.recipient,
    params.fromAddress ?? "",
    params.amount,
    params.sourceChain,
    params.chainId ?? DEFAULT_CHAIN_ID,
  );
  const sig = signBytes(keypair, Buffer.from(msg, "utf8"));
  return {
    signer: keypair.address,
    pubkey: "0x" + keypair.publicKeyBytes.toString("hex"),
    signature: "0x" + sig.toString("hex"),
  };
}

// Decode quantities without parseInt's partial-string acceptance or
// unsafe integer rounding. Numeric input is supported for test helpers.
function safeQuantity(value, name, min = 0) {
  let n;
  if (typeof value === "number") {
    n = value;
  } else if (typeof value === "string" && value.length <= 16 &&
      /^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value)) {
    n = Number(BigInt(value));
  } else {
    throw new Error(`invalid ${name} quantity`);
  }
  if (!Number.isSafeInteger(n) || n < min) throw new Error(`invalid ${name} quantity`);
  return n;
}

function depositTopic(cfg) {
  const topic = String(cfg.depositEventTopic0 || "").trim().toLowerCase();
  if (topic && !/^0x[0-9a-f]{64}$/.test(topic)) {
    throw new Error("DEPOSIT_EVENT_TOPIC0 must be a 32-byte event topic");
  }
  if (!cfg.dryRun && !topic) {
    throw new Error("DEPOSIT_EVENT_TOPIC0 is required for live bridge relaying");
  }
  return topic;
}

/**
 * Parse a Deposit log returned by `eth_getLogs`.
 * Expects `contractToAsset` map of lowercase EVM contract address -> canonical symbol ("USDC" | "USDT" | "WETH").
 * Log data encodes ABI `(uint256 amount, string nusaRecipient)` or test helper JSON in `data` hex / `args`.
 */
export function parseEvmDepositLog(log, contractToAsset, sourceChain = "Ethereum") {
  if (!log || typeof log !== "object") throw new Error("invalid EVM log");
  const addr = String(log.address || "").toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(addr) || !Object.hasOwn(contractToAsset, addr)) {
    throw new Error(`unregistered EVM bridge contract ${addr}`);
  }
  const asset = contractToAsset[addr];
  if (!["USDC", "USDT", "WETH"].includes(asset)) {
    throw new Error(`invalid canonical bridge asset ${asset}`);
  }
  const blockNumber = safeQuantity(log.blockNumber, "blockNumber", 1);
  const txHash = String(log.transactionHash || "");
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error(`invalid transactionHash: ${txHash}`);
  }
  const logIndex = safeQuantity(log.logIndex, "logIndex");

  let amount;
  let recipient;
  if (log.args && log.args.amount !== undefined && log.args.recipient) {
    amount = BigInt(log.args.amount).toString();
    recipient = String(log.args.recipient);
  } else {
    // ABI layout: word0 = uint256 amount, word1 = dynamic bytes offset of recipient string,
    // at offset: 32-byte length of UTF-8 recipient string followed by UTF-8 bytes
    const rawHex = String(log.data || "").replace(/^0x/i, "");
    if (rawHex.length < 192 || rawHex.length % 64 !== 0 || !/^[0-9a-fA-F]+$/.test(rawHex)) {
      throw new Error("EVM log data must contain ABI-encoded (uint256 amount, string recipient)");
    }
    const buf = Buffer.from(rawHex, "hex");
    amount = BigInt("0x" + buf.subarray(0, 32).toString("hex")).toString();
    const offsetBig = BigInt("0x" + buf.subarray(32, 64).toString("hex"));
    if (offsetBig < 64n || offsetBig % 32n !== 0n || offsetBig > BigInt(buf.length - 32)) {
      throw new Error(`invalid ABI string offset ${offsetBig}`);
    }
    const strOffset = Number(offsetBig);
    const strLenBig = BigInt("0x" + buf.subarray(strOffset, strOffset + 32).toString("hex"));
    if (strLenBig <= 0n || strLenBig > 128n || strOffset + 32 + Number(strLenBig) > buf.length) {
      throw new Error(`invalid ABI recipient length ${strLenBig}`);
    }
    const strLen = Number(strLenBig);
    recipient = buf.subarray(strOffset + 32, strOffset + 32 + strLen).toString("utf8");
  }

  if (!/^nusa1[0-9a-z]{20,}$/.test(recipient)) {
    throw new Error(`invalid nusa recipient address: ${recipient}`);
  }
  if (BigInt(amount) <= 0n) {
    throw new Error("deposit amount must be positive");
  }

  return {
    blockNumber,
    logIndex,
    event: {
      event_id: `${txHash}:${logIndex}`,
      recipient,
      amount,
      source_chain: sourceChain,
      asset,
    },
  };
}

/**
 * Construct a complete signed `/bridge/deposit` payload with committee-signed
 * EVM headers (`state_root` + `receipts_root`), Merkle inclusion proof, and
 * threshold claim co-signatures.
 */
export function buildDepositPayload({
  externalChainId,
  nusaChainId = DEFAULT_CHAIN_ID,
  checkpointPrevHash,
  blockHeight,
  blockTimestamp,
  stateRoot,
  receiptsRoot,
  blockEvents,
  eventIndex,
  txId,
  committeeKeypairs,
  claimCoSigners,
  operatorAddress,
  // Batch 51: full unsigned header chain checkpoint+1..eventHeight.
  // The Rust verifier requires continuity from the trusted
  // checkpoint, so a lone header at the event height only verifies
  // when the event sits exactly at checkpoint+1.
  headers: headerChain,
}) {
  const event = blockEvents[eventIndex];
  if (!event) throw new Error("eventIndex out of bounds");
  const unsignedHeaders = headerChain ?? [{
    height: blockHeight,
    prev_hash: checkpointPrevHash,
    events_root: externalEventsRoot(externalChainId, blockEvents),
    timestamp: blockTimestamp,
    state_root: stateRoot,
    receipts_root: receiptsRoot,
  }];
  if (unsignedHeaders.length === 0 ||
      unsignedHeaders[unsignedHeaders.length - 1].height !== blockHeight) {
    throw new Error("header chain must end at the event block height");
  }
  for (let i = 1; i < unsignedHeaders.length; i++) {
    if (unsignedHeaders[i].height !== unsignedHeaders[i - 1].height + 1 ||
        unsignedHeaders[i].prev_hash !==
          externalHeaderHash(externalChainId, unsignedHeaders[i - 1])) {
      throw new Error(`header chain discontinuity at height ${unsignedHeaders[i].height}`);
    }
  }
  const headers = unsignedHeaders.map((h) => ({
    ...h,
    signatures: committeeKeypairs.map((kp) => signExternalHeader(externalChainId, h, kp)),
  }));
  const merkleProof = externalMerkleProof(externalChainId, blockEvents, eventIndex);
  const claimId = `${externalChainId}:${event.event_id}`;
  const sourceField = `${event.source_chain}#${event.asset}`;
  const signatures = claimCoSigners.map((kp) =>
    signBridgeClaim(kp, {
      action: "mint",
      txId,
      claimId,
      recipient: event.recipient,
      amount: event.amount,
      sourceChain: sourceField,
      chainId: nusaChainId,
    }),
  );

  return {
    tx_id: txId,
    asset: event.asset,
    to_address: event.recipient,
    amount: event.amount,
    operator: operatorAddress,
    source_chain: event.source_chain,
    signatures,
    light_client: {
      headers,
      event,
      merkle_proof: merkleProof,
      event_height: blockHeight,
    },
  };
}

const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
const MAX_EVM_RESPONSE_BYTES = 32 * 1024 * 1024;
const MAX_ZARAX_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_SCAN_WINDOW = 256;

/** Env integer with hard bounds (batch 51): garbage or out-of-range
 * values are a startup error, never NaN silently disabling the
 * confirmation lag / poll loop. */
export function parseEnvInt(name, raw, fallback, min, max) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const t = String(raw).trim();
  if (!/^-?\d+$/.test(t)) throw new Error(`${name} must be an integer, got: ${raw}`);
  const n = Number(t);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be in [${min}, ${max}], got: ${raw}`);
  }
  return n;
}

async function fetchWithTimeout(url, init, timeoutMs) {
  // Keep configured destinations and request plain bodies, with the abort
  // signal covering the response stream as well as header acquisition.
  return fetch(url, { ...init,
    headers: { ...init.headers, "accept-encoding": "identity" },
    redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
}

async function evmJsonRpc(rpcUrl, method, params = [], timeoutMs = DEFAULT_FETCH_TIMEOUT_MS) {
  const resp = await fetchWithTimeout(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  }, timeoutMs);
  if (!resp.ok) {
    await resp.body?.cancel().catch(() => {});
    throw new Error(`EVM RPC HTTP ${resp.status}`);
  }
  const body = await boundedResponseJson(resp, MAX_EVM_RESPONSE_BYTES);
  if (!isObject(body) || body.jsonrpc !== "2.0" || body.id !== 1) {
    throw new Error("invalid EVM JSON-RPC response envelope");
  }
  if (body.error !== undefined && body.error !== null) throw new Error("EVM JSON-RPC returned an error");
  if (!Object.hasOwn(body, "result")) throw new Error("invalid EVM JSON-RPC response envelope");
  return body.result;
}

function expectedSourceChain(value) {
  // Match the existing Rust bridge transaction enum mapping.
  switch (value.trim().toLowerCase()) {
    case "bitcoin": return "Bitcoin";
    case "solana": return "Solana";
    case "polygon": return "Polygon";
    case "bsc": return "BSC";
    case "avalanche": return "Avalanche";
    case "zarax": case "nusa": return "ZRAX";
    default: return "Ethereum";
  }
}

function matchesDepositReceipt(body, payload, claimId, blockHeight) {
  return isObject(body) && body.success === true &&
    !Object.hasOwn(body, "error") && (body.pending === undefined || body.pending === false) &&
    body.tx_id === payload.tx_id && body.claim_id === claimId &&
    body.asset === payload.asset && body.amount === payload.amount &&
    body.to_address === payload.to_address && body.external_height === blockHeight;
}

async function verifyCompletedDeposit(cfg, payload, timeoutMs) {
  const headers = cfg.rpcApiKey ? { "x-api-key": cfg.rpcApiKey } : {};
  const resp = await fetchWithTimeout(
    `${cfg.nusaRpcUrl}/bridge/transaction/${encodeURIComponent(payload.tx_id)}`,
    { method: "GET", headers }, timeoutMs);
  if (resp.status !== 200) {
    await resp.body?.cancel().catch(() => {});
    throw new Error("ZaraX replay claim completion not verified");
  }
  const body = await boundedResponseJson(resp, MAX_ZARAX_RESPONSE_BYTES);
  const event = payload.light_client.event;
  if (!isObject(body) || body.id !== payload.tx_id || body.status !== "Completed" ||
      body.from_chain !== expectedSourceChain(payload.source_chain) ||
      body.to_chain !== "ZRAX" || body.from_address !== event.event_id ||
      body.to_address !== payload.to_address || body.token !== payload.asset ||
      body.amount !== payload.amount || body.fee !== "0" || Object.hasOwn(body, "error")) {
    throw new Error("ZaraX replay claim completion not verified");
  }
}

// ---------------------------------------------------------- state (batch 51)
//
// Restart safety: nextBlock / last header / header cache / seen
// event ids / nonce persist atomically (tmp + fsync + rename)
// after every completed height and every submitted event, so a
// restart resumes instead of rescanning from EVM_START_BLOCK and
// resubmitting deposits the node already processed. Dry-run never
// writes state (a previewed deposit must not be marked seen).

export function createRelayerState(cfg) {
  return {
    externalChainId: cfg.externalChainId,
    checkpointHeight: cfg.checkpointHeight,
    checkpointHash: cfg.checkpointHash,
    nextBlock: cfg.startBlock,
    lastHeaderHeight: cfg.startBlock - 1,
    lastHeaderHash: cfg.startBlock === cfg.checkpointHeight + 1
      ? cfg.checkpointHash : null,
    headers: new Map(),
    seenEventIds: new Set(),
    nonce: Math.floor(Date.now() / 1000) * 1000,
  };
}

export function serializeRelayerState(state) {
  return JSON.stringify({
    version: 1,
    externalChainId: state.externalChainId,
    checkpointHeight: state.checkpointHeight,
    checkpointHash: state.checkpointHash,
    nextBlock: state.nextBlock,
    lastHeaderHeight: state.lastHeaderHeight,
    lastHeaderHash: state.lastHeaderHash,
    headers: [...state.headers.values()].sort((a, b) => a.height - b.height),
    seenEventIds: [...state.seenEventIds],
    nonce: state.nonce,
  });
}

export function deserializeRelayerState(raw, cfg) {
  const data = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (!data || data.version !== 1) throw new Error("relayer state: unsupported version");
  if (data.externalChainId !== cfg.externalChainId) {
    throw new Error(
      `relayer state is for external chain ${data.externalChainId}, config is ${cfg.externalChainId}; refusing to resume`);
  }
  const state = createRelayerState(cfg);
  state.nextBlock = data.nextBlock;
  state.lastHeaderHeight = data.lastHeaderHeight;
  state.lastHeaderHash = data.lastHeaderHash;
  state.headers = new Map((data.headers || []).map((h) => [h.height, h]));
  state.seenEventIds = new Set(data.seenEventIds || []);
  state.nonce = data.nonce;
  if (!Number.isSafeInteger(state.nextBlock) || state.nextBlock < 1 ||
      state.lastHeaderHeight !== state.nextBlock - 1 ||
      !Number.isSafeInteger(state.nonce) || state.nonce < 0) {
    throw new Error("relayer state: inconsistent nextBlock/lastHeaderHeight/nonce");
  }
  // Checkpoint rotation: the operator may advance the trusted
  // checkpoint to a height this relayer already built, provided
  // the configured hash matches our computed header hash there.
  if (cfg.checkpointHeight !== data.checkpointHeight ||
      cfg.checkpointHash !== data.checkpointHash) {
    const at = state.headers.get(cfg.checkpointHeight);
    const computed = cfg.checkpointHeight === data.checkpointHeight
      ? data.checkpointHash
      : at ? externalHeaderHash(cfg.externalChainId, at) : null;
    if (cfg.checkpointHeight < data.checkpointHeight || computed !== cfg.checkpointHash) {
      throw new Error(
        "relayer state checkpoint does not match config and is not a verifiable rotation; refusing to resume");
    }
    for (const h of [...state.headers.keys()]) {
      if (h <= cfg.checkpointHeight) state.headers.delete(h);
    }
    state.checkpointHeight = cfg.checkpointHeight;
    state.checkpointHash = cfg.checkpointHash;
  }
  return state;
}

// The generated v1 state has at most one checkpoint window of headers
// and the bounded recent-event set. Keep a generous 4 MiB file budget;
// this is local file admission only, not a checkpoint/replay rule change.
const MAX_RELAYER_STATE_BYTES = 4 * 1024 * 1024;

function stateFileInfo(file) {
  let info;
  try { info = fs.lstatSync(file); }
  catch (err) { if (err.code === "ENOENT") return null; throw err; }
  if (!info.isFile() || info.isSymbolicLink()) {
    throw new Error("relayer state must be a regular file, not a link or special file");
  }
  return info;
}

function sameStateFile(a, b) {
  return a && b && a.isFile() && b.isFile() &&
    a.dev === b.dev && a.ino === b.ino && a.size === b.size &&
    a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}

export function saveRelayerState(statePath, state) {
  const dest = path.resolve(statePath);
  const directory = path.dirname(dest);
  const initial = stateFileInfo(dest);
  const body = serializeRelayerState(state) + "\n";
  if (Buffer.byteLength(body) > MAX_RELAYER_STATE_BYTES) {
    throw new Error("relayer state exceeds file budget");
  }
  // Exclusive owner-only temporary in a trusted same-volume directory.
  // Never truncate a predictable pathname or an existing state inode.
  const tmpDir = fs.mkdtempSync(path.join(directory, ".relayer-state-"));
  const tmp = path.join(tmpDir, "state.json");
  try {
    const fd = fs.openSync(tmp, "wx", 0o600);
    try {
      fs.writeFileSync(fd, body);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    const current = stateFileInfo(dest);
    if (initial === null) {
      if (current !== null) throw new Error("relayer state appeared during save");
      fs.linkSync(tmp, dest); // exclusive fresh creation, no replacement
    } else {
      if (!sameStateFile(initial, current)) throw new Error("relayer state changed during save");
      fs.renameSync(tmp, dest);
    }
    try {
      const dirFd = fs.openSync(directory, "r");
      try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
    } catch { /* directory fsync is best-effort, as before */ }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function loadRelayerState(statePath, cfg) {
  if (!statePath) return createRelayerState(cfg);
  const initial = stateFileInfo(statePath);
  if (initial === null) return createRelayerState(cfg);
  if (initial.size < 1 || initial.size > MAX_RELAYER_STATE_BYTES) {
    throw new Error("relayer state exceeds file budget or is empty");
  }
  let fd;
  try {
    fd = fs.openSync(statePath, fs.constants.O_RDONLY |
      (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    const stat = fs.fstatSync(fd);
    if (!sameStateFile(initial, stat)) throw new Error("relayer state changed before read");
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (!count) break;
      length += count;
    }
    if (length !== stat.size || !sameStateFile(stat, fs.fstatSync(fd))) {
      throw new Error("relayer state changed while reading");
    }
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(buffer.subarray(0, length));
    return deserializeRelayerState(text, cfg);
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

function persist(cfg, state) {
  if (cfg.dryRun || !cfg.statePath) return;
  saveRelayerState(cfg.statePath, state);
}

export async function pollOnce(cfg, state) {
  const timeoutMs = cfg.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  // Live relayers must explicitly bind the selected contract ABI event.
  const topic = depositTopic(cfg);
  if (state.nextBlock <= cfg.checkpointHeight) {
    throw new Error(
      `nextBlock ${state.nextBlock} is at/below checkpoint height ${cfg.checkpointHeight}; ` +
      `set EVM_START_BLOCK=${cfg.checkpointHeight + 1} (events at/below the checkpoint cannot be proven)`);
  }
  if (state.lastHeaderHeight !== state.nextBlock - 1 || !state.lastHeaderHash) {
    throw new Error(
      "relayer state has no header hash for the block before nextBlock; " +
      "start from checkpoint+1 or restore the persisted state");
  }
  const maxProvable = cfg.checkpointHeight + MAX_CHECKPOINT_AGE_BLOCKS;
  if (state.nextBlock > maxProvable) {
    throw new Error(
      `checkpoint too old: next block ${state.nextBlock} is beyond checkpoint ` +
      `${cfg.checkpointHeight}+${MAX_CHECKPOINT_AGE_BLOCKS}; rotate the trusted checkpoint ` +
      `to height ${state.lastHeaderHeight} hash ${state.lastHeaderHash} on the validators and in relayer env, then restart`);
  }
  const tipHex = await evmJsonRpc(cfg.evmRpcUrl, "eth_blockNumber", [], timeoutMs);
  const tip = safeQuantity(tipHex, "EVM tip");
  const safeTip = tip - cfg.confirmations;
  if (safeTip < state.nextBlock) return { processed: 0, safeTip };

  const scanWindow = cfg.scanWindow ?? DEFAULT_SCAN_WINDOW;
  const toBlock = Math.min(safeTip, maxProvable, state.nextBlock + scanWindow - 1);
  const contracts = Object.keys(cfg.contractToAsset);
  const logFilter = {
    fromBlock: "0x" + state.nextBlock.toString(16),
    toBlock: "0x" + toBlock.toString(16),
    address: contracts,
  };
  if (topic) {
    logFilter.topics = [topic];
  }
  const logs = await evmJsonRpc(cfg.evmRpcUrl, "eth_getLogs", [logFilter], timeoutMs);
  if (!Array.isArray(logs)) throw new Error("eth_getLogs did not return an array");

  // Group parsed events per block, ordered by logIndex so the
  // canonical events_root is identical across retries regardless
  // of RPC return order.
  const byBlock = new Map();
  const seenIds = new Set();
  const seenSlots = new Set();
  for (const log of logs) {
    try {
      if (!log || typeof log !== "object") throw new Error("invalid EVM log");
      if (log.removed !== undefined && log.removed !== false) {
        throw new Error("removed or malformed EVM log");
      }
      // The JSON-RPC result must carry actual ABI data, not the
      // permissive decoded args accepted by the standalone test helper.
      if (log.args !== undefined) throw new Error("unexpected decoded log args");
      if (topic && (!Array.isArray(log.topics) || typeof log.topics[0] !== "string" ||
          log.topics[0].toLowerCase() !== topic)) {
        throw new Error("deposit log topic mismatch");
      }
      if (!/^0x[0-9a-f]{64}$/.test(log.transactionHash || "")) {
        throw new Error("non-canonical transactionHash in EVM RPC log");
      }
      if (!/^0x[0-9a-fA-F]{64}$/.test(log.blockHash || "")) {
        throw new Error("missing or invalid blockHash in EVM log");
      }
      const parsed = parseEvmDepositLog(log, cfg.contractToAsset, cfg.sourceChain);
      if (parsed.blockNumber < state.nextBlock || parsed.blockNumber > toBlock) {
        throw new Error(`log block ${parsed.blockNumber} outside scanned range`);
      }
      const slot = `${parsed.blockNumber}:${parsed.logIndex}`;
      if (seenIds.has(parsed.event.event_id) || seenSlots.has(slot)) {
        throw new Error("duplicate deposit event identity or block logIndex");
      }
      seenIds.add(parsed.event.event_id);
      seenSlots.add(slot);
      if (!byBlock.has(parsed.blockNumber)) byBlock.set(parsed.blockNumber, []);
      byBlock.get(parsed.blockNumber).push({
        ...parsed, blockHash: log.blockHash.toLowerCase(),
      });
    } catch (err) {
      // Never silently commit an empty/partial events root and advance
      // past an unparseable selected deposit. Retry the entire batch.
      throw new Error(`invalid selected deposit log; not advancing: ${err.message}`);
    }
  }
  for (const list of byBlock.values()) list.sort((a, b) => a.logIndex - b.logIndex);

  // Preflight the entire bounded scan window before signing any claim,
  // changing the state cursor or reserving a submission nonce. Match
  // log block hashes against the fetched EVM blocks to catch stale
  // logs, and verify consecutive actual EVM hashes within this scan.
  const validatedBlocks = new Map();
  let previousEvmHash = null;
  for (let blkNum = state.nextBlock; blkNum <= toBlock; blkNum++) {
    const blk = await evmJsonRpc(cfg.evmRpcUrl, "eth_getBlockByNumber", [
      "0x" + blkNum.toString(16),
      false,
    ], timeoutMs);
    if (!blk || safeQuantity(blk.number, "block number", 1) !== blkNum) {
      throw new Error(`EVM block ${blkNum} missing or mismatched; not advancing`);
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(blk.hash || "") ||
        !/^0x[0-9a-fA-F]{64}$/.test(blk.parentHash || "") ||
        !/^0x[0-9a-fA-F]{64}$/.test(blk.stateRoot || "") ||
        !/^0x[0-9a-fA-F]{64}$/.test(blk.receiptsRoot || "")) {
      throw new Error(`EVM block ${blkNum} has malformed hash/roots; not advancing`);
    }
    const blockHash = blk.hash.toLowerCase();
    if (previousEvmHash !== null && blk.parentHash.toLowerCase() !== previousEvmHash) {
      throw new Error(`EVM scan has discontinuous block hashes at ${blkNum}; not advancing`);
    }
    if ((byBlock.get(blkNum) || []).some((parsed) => parsed.blockHash !== blockHash)) {
      throw new Error(`EVM deposit log blockHash mismatch at ${blkNum}; not advancing`);
    }
    previousEvmHash = blockHash;
    validatedBlocks.set(blkNum, {
      timestamp: safeQuantity(blk.timestamp, "block timestamp", 1),
      stateRoot: blk.stateRoot,
      receiptsRoot: blk.receiptsRoot,
    });
  }

  let processed = 0;
  let skippedProcessed = 0;
  for (let blkNum = state.nextBlock; blkNum <= toBlock; blkNum++) {
    const blk = validatedBlocks.get(blkNum);
    const events = (byBlock.get(blkNum) || []).map((p) => p.event);
    const header = {
      height: blkNum,
      prev_hash: state.lastHeaderHash,
      events_root: externalEventsRoot(cfg.externalChainId, events),
      timestamp: blk.timestamp,
      state_root: blk.stateRoot,
      receipts_root: blk.receiptsRoot,
    };
    // Full continuity chain checkpoint+1..blkNum from the cache.
    const headerChain = [];
    for (let h = cfg.checkpointHeight + 1; h < blkNum; h++) {
      const cached = state.headers.get(h);
      if (!cached) {
        throw new Error(
          `missing cached header ${h} for continuity chain; restore state or restart from checkpoint+1`);
      }
      headerChain.push(cached);
    }
    headerChain.push(header);

    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      if (state.seenEventIds.has(ev.event_id)) continue;
      const txId = `evm-dep-${cfg.externalChainId}-${ev.event_id.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
      const payload = buildDepositPayload({
        externalChainId: cfg.externalChainId,
        nusaChainId: cfg.nusaChainId,
        blockHeight: blkNum,
        blockEvents: events,
        eventIndex: i,
        txId,
        committeeKeypairs: cfg.committeeKeypairs,
        claimCoSigners: cfg.claimCoSigners,
        operatorAddress: cfg.operatorKeypair.address,
        headers: headerChain,
      });

      if (cfg.dryRun) {
        console.log(`[relayer][DRY_RUN] Would submit /bridge/deposit tx_id=${txId} asset=${ev.asset} amount=${ev.amount} to=${ev.recipient} headers=${headerChain.length}`);
      } else {
        const bodyStr = JSON.stringify(payload);
        const ts = Math.floor(Date.now() / 1000);
        // Reserve + persist the nonce BEFORE submitting so a crash
        // after submission cannot reuse it for a different body.
        const nonce = state.nonce++;
        persist(cfg, state);
        const headers = {
          "content-type": "application/json",
          ...signedModuleHeaders(cfg.operatorKeypair, "/bridge/deposit", bodyStr, nonce, ts, {
            chainId: cfg.nusaChainId,
          }),
        };
        if (cfg.rpcApiKey) headers["x-api-key"] = cfg.rpcApiKey;
        const resp = await fetchWithTimeout(`${cfg.nusaRpcUrl}/bridge/deposit`, {
          method: "POST",
          headers,
          body: bodyStr,
        }, timeoutMs);
        const resJson = await boundedResponseJson(resp, MAX_ZARAX_RESPONSE_BYTES);
        const claimId = `${cfg.externalChainId}:${ev.event_id}`;
        if (resp.status === 200 && matchesDepositReceipt(resJson, payload, claimId, blkNum)) {
          console.log(`[relayer] Submitted ${txId} (claim=${claimId}, height=${blkNum})`);
        } else if (resp.status !== 202 && isObject(resJson) && resJson.success === false &&
            (resJson.error === "Transaction ID already exists" ||
             resJson.error === `bridge claim ${claimId} already processed (replay rejected)`)) {
          // A text error is not completion evidence. Read the committed
          // deterministic transaction and match the exact event and asset.
          await verifyCompletedDeposit(cfg, payload, timeoutMs);
          console.log(`[relayer] ${txId} verified completed on configured ZaraX RPC; skipping`);
          skippedProcessed++;
        } else {
          // Pending, malformed, or mismatched output must not mark anything
          // as seen or advance the current block. Nonce reservation remains.
          throw new Error(`ZaraX /bridge/deposit completion not verified (HTTP ${resp.status})`);
        }
      }
      state.seenEventIds.add(ev.event_id);
      if (state.seenEventIds.size > 10_000) {
        const first = state.seenEventIds.values().next().value;
        state.seenEventIds.delete(first);
      }
      persist(cfg, state);
      processed++;
    }
    // Height complete: advance the chain head and persist before
    // moving on, so restart resumes at blkNum+1 with the cache.
    state.headers.set(blkNum, header);
    state.lastHeaderHeight = blkNum;
    state.lastHeaderHash = externalHeaderHash(cfg.externalChainId, header);
    state.nextBlock = blkNum + 1;
    persist(cfg, state);
  }

  return { processed, skippedProcessed, safeTip };
}

function loadConfigFromEnv() {
  // CLI-only opt-in downgrade guard. All three existing signature
  // roles are classical, including dry runs which still sign headers
  // and claims. Refuse before parsing seeds or loading restart state.
  const requirePq = process.env.NUSA_REQUIRE_PQ;
  if (requirePq !== undefined) {
    const policy = requirePq.trim().toLowerCase();
    if (policy !== "true" && policy !== "false") {
      throw new Error("NUSA_REQUIRE_PQ must be true or false when set");
    }
    if (policy === "true") {
      throw new Error("NUSA_REQUIRE_PQ=true: bridge relayer signing is classical-only; refusing startup");
    }
  }
  const parseSeeds = (raw) =>
    String(raw || "")
      .split(",")
      .map((s) => s.trim().replace(/^0x/i, ""))
      .filter(Boolean)
      .map((hex) => {
        if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error("Ed25519 seed must be 32-byte hex");
        const buf = Buffer.from(hex, "hex");
        try { return keypairFromSeed(buf); } finally { buf.fill(0); }
      });

  const contractToAsset = {};
  for (const pair of String(process.env.EVM_BRIDGE_CONTRACTS || "").split(",")) {
    const [addr, sym] = pair.split("=").map((s) => (s || "").trim());
    if (addr && sym) contractToAsset[addr.toLowerCase()] = sym.toUpperCase();
  }

  const opSeeds = parseSeeds(process.env.OPERATOR_SEED_HEX);
  if (opSeeds.length !== 1) {
    throw new Error("OPERATOR_SEED_HEX must contain one 32-byte hex seed");
  }
  const committeeKeypairs = parseSeeds(process.env.COMMITTEE_SEEDS_HEX);
  const claimCoSigners = parseSeeds(process.env.CLAIM_COSIGNER_SEEDS_HEX || process.env.COMMITTEE_SEEDS_HEX);
  if (committeeKeypairs.length === 0) {
    throw new Error("COMMITTEE_SEEDS_HEX must contain at least one signer seed");
  }

  const dryRun = process.env.DRY_RUN !== "false";
  if (Object.keys(contractToAsset).length === 0) {
    throw new Error("EVM_BRIDGE_CONTRACTS must contain at least one <0xContract>=<SYMBOL> pair");
  }
  for (const addr of Object.keys(contractToAsset)) {
    if (!/^0x[0-9a-f]{40}$/.test(addr)) throw new Error(`invalid EVM bridge contract address: ${addr}`);
  }
  const depositEventTopic0 = depositTopic({
    dryRun,
    depositEventTopic0: process.env.DEPOSIT_EVENT_TOPIC0,
  });
  const checkpointHash = process.env.BRIDGE_EXTERNAL_CHECKPOINT_HASH || sha256Hex("genesis");
  if (!/^0x[0-9a-fA-F]{64}$/.test(checkpointHash)) {
    throw new Error("BRIDGE_EXTERNAL_CHECKPOINT_HASH must be 0x + 64 hex chars");
  }
  return {
    dryRun,
    evmRpcUrl: process.env.EVM_RPC_URL || "http://127.0.0.1:8546",
    nusaRpcUrl: (process.env.NUSA_RPC_URL || "http://127.0.0.1:8545").replace(/\/+$/, ""),
    rpcApiKey: process.env.RPC_API_KEY || "",
    externalChainId: process.env.BRIDGE_EXTERNAL_CHAIN_ID || "eth-sepolia",
    sourceChain: process.env.EVM_SOURCE_CHAIN || "Ethereum",
    nusaChainId: parseChainId(process.env.NUSA_CHAIN_ID),
    confirmations: parseEnvInt("EVM_CONFIRMATIONS", process.env.EVM_CONFIRMATIONS, DEFAULT_CONFIRMATIONS, 0, 10_000),
    checkpointHeight: parseEnvInt("BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT", process.env.BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT, 0, 0, Number.MAX_SAFE_INTEGER),
    startBlock: parseEnvInt("EVM_START_BLOCK", process.env.EVM_START_BLOCK, 1, 1, Number.MAX_SAFE_INTEGER),
    checkpointHash,
    pollIntervalMs: parseEnvInt("POLL_INTERVAL_MS", process.env.POLL_INTERVAL_MS, 5000, 250, 300_000),
    fetchTimeoutMs: parseEnvInt("RELAYER_FETCH_TIMEOUT_MS", process.env.RELAYER_FETCH_TIMEOUT_MS, DEFAULT_FETCH_TIMEOUT_MS, 1000, 60_000),
    scanWindow: parseEnvInt("RELAYER_SCAN_WINDOW", process.env.RELAYER_SCAN_WINDOW, DEFAULT_SCAN_WINDOW, 1, MAX_CHECKPOINT_AGE_BLOCKS),
    statePath: process.env.RELAYER_STATE_PATH || "relayer-state.json",
    contractToAsset,
    depositEventTopic0,
    operatorKeypair: opSeeds[0],
    committeeKeypairs,
    claimCoSigners,
  };
}

async function main() {
  const cfg = loadConfigFromEnv();
  console.log(
    `[relayer] Starting (dryRun=${cfg.dryRun}, externalChain=${cfg.externalChainId}, ` +
      `nusaRpc=${cfg.nusaRpcUrl}, operator=${cfg.operatorKeypair.address})`,
  );
  const state = loadRelayerState(cfg.statePath, cfg);
  console.log(
    `[relayer] Resuming at block ${state.nextBlock} (checkpoint ${cfg.checkpointHeight}, ` +
      `seen=${state.seenEventIds.size}, state=${cfg.statePath}${cfg.dryRun ? ", dry-run: state not written" : ""})`,
  );
  for (;;) {
    try {
      await pollOnce(cfg, state);
    } catch (err) {
      console.error(`[relayer] Poll error: ${err.message}`);
    }
    await new Promise((r) => setTimeout(r, cfg.pollIntervalMs));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
