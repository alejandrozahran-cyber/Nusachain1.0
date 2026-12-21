#!/usr/bin/env node
// Nusa Chain Cross-Chain EVM Bridge Relayer (Zero-Dependency Node >= 18 ESM)
//
// Polls an EVM JSON-RPC endpoint for finalized Deposit/Lock logs on
// configured bridge contracts, constructs a committee-signed
// v2 ExternalHeader chain (with EVM state_root & receipts_root),
// builds the Merkle inclusion proof + threshold bridge-claim co-signatures,
// and submits to POST /bridge/deposit on Nusa Chain.
//
// Safe by default: DRY_RUN=true unless explicitly set DRY_RUN=false.

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  DEFAULT_CHAIN_ID,
  keypairFromSeed,
  signBytes,
  signedModuleHeaders,
} from "../wallet-app/lib.mjs";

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

/**
 * Parse a Deposit log returned by `eth_getLogs`.
 * Expects `contractToAsset` map of lowercase EVM contract address -> canonical symbol ("USDC" | "USDT" | "WETH").
 * Log data encodes ABI `(uint256 amount, string nusaRecipient)` or test helper JSON in `data` hex / `args`.
 */
export function parseEvmDepositLog(log, contractToAsset, sourceChain = "Ethereum") {
  if (!log || typeof log !== "object") throw new Error("invalid EVM log");
  const addr = String(log.address || "").toLowerCase();
  const asset = contractToAsset[addr];
  if (!asset) {
    throw new Error(`unregistered EVM bridge contract ${addr}`);
  }
  const blockNumber = typeof log.blockNumber === "string"
    ? Number.parseInt(log.blockNumber, 16)
    : Number(log.blockNumber);
  if (!Number.isInteger(blockNumber) || blockNumber <= 0) {
    throw new Error(`invalid blockNumber in EVM log: ${log.blockNumber}`);
  }
  const txHash = String(log.transactionHash || "");
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error(`invalid transactionHash: ${txHash}`);
  }
  const logIndex = typeof log.logIndex === "string"
    ? Number.parseInt(log.logIndex, 16)
    : Number(log.logIndex ?? 0);
  if (!Number.isInteger(logIndex) || logIndex < 0) {
    throw new Error(`invalid logIndex: ${log.logIndex}`);
  }

  let amount;
  let recipient;
  if (log.args && log.args.amount !== undefined && log.args.recipient) {
    amount = BigInt(log.args.amount).toString();
    recipient = String(log.args.recipient);
  } else {
    // ABI layout: word0 = uint256 amount, word1 = dynamic bytes offset of recipient string,
    // at offset: 32-byte length of UTF-8 recipient string followed by UTF-8 bytes
    const rawHex = String(log.data || "").replace(/^0x/i, "");
    if (rawHex.length < 192 || !/^[0-9a-fA-F]+$/.test(rawHex)) {
      throw new Error("EVM log data must contain ABI-encoded (uint256 amount, string recipient)");
    }
    const buf = Buffer.from(rawHex, "hex");
    amount = BigInt("0x" + buf.subarray(0, 32).toString("hex")).toString();
    const offsetBig = BigInt("0x" + buf.subarray(32, 64).toString("hex"));
    if (offsetBig < 64n || offsetBig > BigInt(buf.length - 32)) {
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
}) {
  const event = blockEvents[eventIndex];
  if (!event) throw new Error("eventIndex out of bounds");
  const header = {
    height: blockHeight,
    prev_hash: checkpointPrevHash,
    events_root: externalEventsRoot(externalChainId, blockEvents),
    timestamp: blockTimestamp,
    state_root: stateRoot,
    receipts_root: receiptsRoot,
    signatures: [],
  };
  header.signatures = committeeKeypairs.map((kp) =>
    signExternalHeader(externalChainId, header, kp),
  );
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
      headers: [header],
      event,
      merkle_proof: merkleProof,
      event_height: blockHeight,
    },
  };
}

async function evmJsonRpc(rpcUrl, method, params = []) {
  const resp = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!resp.ok) throw new Error(`EVM RPC HTTP ${resp.status}`);
  const body = await resp.json();
  if (body.error) throw new Error(`EVM RPC error: ${JSON.stringify(body.error)}`);
  return body.result;
}

export async function pollOnce(cfg, state) {
  const tipHex = await evmJsonRpc(cfg.evmRpcUrl, "eth_blockNumber");
  const tip = Number.parseInt(tipHex, 16);
  const safeTip = tip - cfg.confirmations;
  if (safeTip < state.nextBlock) return { processed: 0, safeTip };

  const toBlock = Math.min(safeTip, state.nextBlock + MAX_CHECKPOINT_AGE_BLOCKS - 1);
  const contracts = Object.keys(cfg.contractToAsset);
  const logFilter = {
    fromBlock: "0x" + state.nextBlock.toString(16),
    toBlock: "0x" + toBlock.toString(16),
    address: contracts,
  };
  if (cfg.depositEventTopic0) {
    logFilter.topics = [cfg.depositEventTopic0];
  }
  const logs = await evmJsonRpc(cfg.evmRpcUrl, "eth_getLogs", [logFilter]);

  // Group ALL parsed events per block first so canonical block Merkle roots remain identical across partial retries.
  const byBlock = new Map();
  for (const log of logs) {
    try {
      const parsed = parseEvmDepositLog(log, cfg.contractToAsset, cfg.sourceChain);
      if (!byBlock.has(parsed.blockNumber)) byBlock.set(parsed.blockNumber, []);
      byBlock.get(parsed.blockNumber).push(parsed.event);
    } catch (err) {
      console.warn(`[relayer] Skipping unparseable log: ${err.message}`);
    }
  }

  let processed = 0;
  for (const [blkNum, events] of [...byBlock.entries()].sort((a, b) => a[0] - b[0])) {
    const blk = await evmJsonRpc(cfg.evmRpcUrl, "eth_getBlockByNumber", [
      "0x" + blkNum.toString(16),
      false,
    ]);
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      if (state.seenEventIds.has(ev.event_id)) continue;
      const txId = `evm-dep-${cfg.externalChainId}-${ev.event_id.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
      const payload = buildDepositPayload({
        externalChainId: cfg.externalChainId,
        nusaChainId: cfg.nusaChainId,
        checkpointPrevHash: state.lastHeaderHash,
        blockHeight: blkNum,
        blockTimestamp: Number.parseInt(blk.timestamp, 16),
        stateRoot: blk.stateRoot,
        receiptsRoot: blk.receiptsRoot,
        blockEvents: events,
        eventIndex: i,
        txId,
        committeeKeypairs: cfg.committeeKeypairs,
        claimCoSigners: cfg.claimCoSigners,
        operatorAddress: cfg.operatorKeypair.address,
      });

      if (cfg.dryRun) {
        console.log(`[relayer][DRY_RUN] Would submit /bridge/deposit tx_id=${txId} asset=${ev.asset} amount=${ev.amount} to=${ev.recipient}`);
      } else {
        const bodyStr = JSON.stringify(payload);
        const ts = Math.floor(Date.now() / 1000);
        const nonce = state.nonce++;
        const headers = {
          "content-type": "application/json",
          ...signedModuleHeaders(cfg.operatorKeypair, "/bridge/deposit", bodyStr, nonce, ts, {
            chainId: cfg.nusaChainId,
          }),
        };
        if (cfg.rpcApiKey) headers["x-api-key"] = cfg.rpcApiKey;
        const resp = await fetch(`${cfg.nusaRpcUrl}/bridge/deposit`, {
          method: "POST",
          headers,
          body: bodyStr,
        });
        const resJson = await resp.json();
        if (!resp.ok || !resJson.success) {
          throw new Error(`Nusa /bridge/deposit failed (${resp.status}): ${JSON.stringify(resJson)}`);
        }
        console.log(`[relayer] Submitted ${txId} (claim=${resJson.claim_id}, height=${resJson.external_height})`);
      }
      state.seenEventIds.add(ev.event_id);
      if (state.seenEventIds.size > 10_000) {
        const first = state.seenEventIds.values().next().value;
        state.seenEventIds.delete(first);
      }
      processed++;
    }
    state.lastHeaderHash = externalHeaderHash(cfg.externalChainId, {
      height: blkNum,
      prev_hash: state.lastHeaderHash,
      events_root: externalEventsRoot(cfg.externalChainId, events),
      timestamp: Number.parseInt(blk.timestamp, 16),
      state_root: blk.stateRoot,
      receipts_root: blk.receiptsRoot,
    });
  }

  state.nextBlock = toBlock + 1;
  return { processed, safeTip };
}

function loadConfigFromEnv() {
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
  return {
    dryRun,
    evmRpcUrl: process.env.EVM_RPC_URL || "http://127.0.0.1:8546",
    nusaRpcUrl: (process.env.NUSA_RPC_URL || "http://127.0.0.1:8545").replace(/\/+$/, ""),
    rpcApiKey: process.env.RPC_API_KEY || "",
    externalChainId: process.env.BRIDGE_EXTERNAL_CHAIN_ID || "eth-sepolia",
    sourceChain: process.env.EVM_SOURCE_CHAIN || "Ethereum",
    nusaChainId: Number.parseInt(process.env.NUSA_CHAIN_ID || String(DEFAULT_CHAIN_ID), 10),
    confirmations: Number.parseInt(process.env.EVM_CONFIRMATIONS || String(DEFAULT_CONFIRMATIONS), 10),
    startBlock: Number.parseInt(process.env.EVM_START_BLOCK || "1", 10),
    checkpointHash: process.env.BRIDGE_EXTERNAL_CHECKPOINT_HASH || sha256Hex("genesis"),
    pollIntervalMs: Number.parseInt(process.env.POLL_INTERVAL_MS || "5000", 10),
    contractToAsset,
    depositEventTopic0: process.env.DEPOSIT_EVENT_TOPIC0 || "",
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
  const state = {
    nextBlock: cfg.startBlock,
    lastHeaderHash: cfg.checkpointHash,
    nonce: Math.floor(Date.now() / 1000) * 1000,
    seenEventIds: new Set(),
  };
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
