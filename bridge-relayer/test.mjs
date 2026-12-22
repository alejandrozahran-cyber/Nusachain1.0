import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { keypairFromSeed } from "../wallet-app/lib.mjs";
import {
  bridgeClaimMessage,
  buildDepositPayload,
  externalEventLeaf,
  externalEventsRoot,
  externalHeaderHash,
  externalMerkleProof,
  parseEvmDepositLog,
  parseEnvInt,
  pollOnce,
  createRelayerState,
  loadRelayerState,
  saveRelayerState,
  signExternalHeader,
  verifyMerkleProof,
} from "./relayer.mjs";

function testKeypair(byteVal) {
  const seed = Buffer.alloc(32, byteVal);
  return keypairFromSeed(seed);
}

function encodeDepositLogData(amountBigInt, recipient) {
  const amountBuf = Buffer.alloc(32);
  let x = BigInt(amountBigInt);
  for (let i = 31; i >= 0; i--) {
    amountBuf[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  const offsetBuf = Buffer.alloc(32);
  offsetBuf[31] = 0x40;
  const recBytes = Buffer.from(recipient, "utf8");
  const lenBuf = Buffer.alloc(32);
  lenBuf.writeUInt32BE(recBytes.length, 28);
  const padLen = Math.ceil(recBytes.length / 32) * 32;
  const dataBytes = Buffer.alloc(padLen);
  recBytes.copy(dataBytes, 0);
  return "0x" + Buffer.concat([amountBuf, offsetBuf, lenBuf, dataBytes]).toString("hex");
}

describe("bridge-relayer primitives", () => {
  it("computes domain-separated v2 EVM header hashes binding state_root & receipts_root", () => {
    const h = {
      height: 101,
      prev_hash: "0x" + "11".repeat(32),
      events_root: "0x" + "22".repeat(32),
      state_root: "0x" + "33".repeat(32),
      receipts_root: "0x" + "44".repeat(32),
      timestamp: 1700000000,
    };
    const hash1 = externalHeaderHash("eth-sepolia", h);
    assert.match(hash1, /^0x[0-9a-f]{64}$/);
    const tampered = { ...h, state_root: "0x" + "55".repeat(32) };
    assert.notEqual(hash1, externalHeaderHash("eth-sepolia", tampered));
  });

  it("constructs & verifies Merkle proofs and threshold claim signatures", () => {
    const alice = testKeypair(1).address;
    const bob = testKeypair(2).address;
    const ev1 = {
      event_id: "0xaaa:0",
      recipient: alice,
      amount: "250000000",
      source_chain: "Ethereum",
      asset: "USDC",
    };
    const ev2 = {
      event_id: "0xbbb:1",
      recipient: bob,
      amount: "1000000000000000000",
      source_chain: "Ethereum",
      asset: "WETH",
    };
    const events = [ev1, ev2];
    const root = externalEventsRoot("eth-sepolia", events);
    const proof = externalMerkleProof("eth-sepolia", events, 0);
    verifyMerkleProof("eth-sepolia", ev1, proof, root);

    // Leaf is asset-bound (USDC != USDT).
    assert.notEqual(
      externalEventLeaf("eth-sepolia", ev1),
      externalEventLeaf("eth-sepolia", { ...ev1, asset: "USDT" }),
    );
  });

  it("decodes ABI-encoded EVM Deposit logs and builds signed /bridge/deposit payload", () => {
    const alice = testKeypair(1).address;
    const op = testKeypair(11);
    const co1 = testKeypair(11);
    const co2 = testKeypair(12);
    const contractAddr = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
    const parsed = parseEvmDepositLog(
      {
        address: contractAddr,
        blockNumber: "0x65",
        transactionHash: "0x" + "ab".repeat(32),
        logIndex: "0x2",
        data: encodeDepositLogData(250_000_000n, alice),
      },
      { [contractAddr]: "USDC" },
      "Ethereum",
    );
    assert.equal(parsed.blockNumber, 101);
    assert.equal(parsed.event.asset, "USDC");
    assert.equal(parsed.event.amount, "250000000");
    assert.equal(parsed.event.recipient, alice);

    const payload = buildDepositPayload({
      externalChainId: "eth-sepolia",
      checkpointPrevHash: "0x" + "00".repeat(32),
      blockHeight: 101,
      blockTimestamp: 1700000000,
      stateRoot: "0x" + "33".repeat(32),
      receiptsRoot: "0x" + "44".repeat(32),
      blockEvents: [parsed.event],
      eventIndex: 0,
      txId: "dep-relayer-1",
      committeeKeypairs: [co1, co2],
      claimCoSigners: [co1, co2],
      operatorAddress: op.address,
    });
    assert.equal(payload.signatures.length, 2);
    assert.equal(payload.light_client.headers.length, 1);
    assert.equal(payload.light_client.headers[0].signatures.length, 2);
    assert.equal(payload.asset, "USDC");

    // Verify claim signature independently with Node Ed25519 verify.
    const msg = bridgeClaimMessage(
      "mint",
      "dep-relayer-1",
      `eth-sepolia:${parsed.event.event_id}`,
      alice,
      "",
      "250000000",
      "Ethereum#USDC",
    );
    const pubKeyObj = crypto.createPublicKey(co1.privateKey);
    const sigBuf = Buffer.from(payload.signatures[0].signature.slice(2), "hex");
    assert.equal(crypto.verify(null, Buffer.from(msg, "utf8"), pubKeyObj, sigBuf), true);

    // Header committee signature matches signExternalHeader.
    const expectedSig = signExternalHeader("eth-sepolia", payload.light_client.headers[0], co1);
    assert.equal(payload.light_client.headers[0].signatures[0].signature, expectedSig.signature);

    // Dynamic ABI offset (0x60 = 96 bytes instead of 0x40 = 64 bytes) decodes accurately.
    const amountBuf = Buffer.alloc(32);
    amountBuf[31] = 100;
    const offsetBuf = Buffer.alloc(32);
    offsetBuf[31] = 0x60;
    const padWord = Buffer.alloc(32);
    const recBytes = Buffer.from(alice, "utf8");
    const lenBuf = Buffer.alloc(32);
    lenBuf.writeUInt32BE(recBytes.length, 28);
    const dataBytes = Buffer.alloc(Math.ceil(recBytes.length / 32) * 32);
    recBytes.copy(dataBytes, 0);
    const dynLog = parseEvmDepositLog(
      {
        address: contractAddr,
        blockNumber: "0x66",
        transactionHash: "0x" + "cd".repeat(32),
        logIndex: "0x0",
        data: "0x" + Buffer.concat([amountBuf, offsetBuf, padWord, lenBuf, dataBytes]).toString("hex"),
      },
      { [contractAddr]: "USDC" },
      "Ethereum",
    );
    assert.equal(dynLog.event.recipient, alice);
    assert.equal(dynLog.event.amount, "100");
  });
});

describe("batch 51 relayer continuity + restart", () => {
  const alice = testKeypair(1).address;
  const contractAddr = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  function mockCfg(overrides = {}) {
    const op = testKeypair(11);
    return {
      dryRun: false,
      evmRpcUrl: "http://evm.invalid",
      nusaRpcUrl: "http://nusa.invalid",
      rpcApiKey: "",
      externalChainId: "eth-sepolia",
      sourceChain: "Ethereum",
      nusaChainId: 1313376900,
      confirmations: 0,
      checkpointHeight: 100,
      checkpointHash: "0x" + "00".repeat(32),
      startBlock: 101,
      contractToAsset: { [contractAddr]: "USDC" },
      depositEventTopic0: "",
      operatorKeypair: op,
      committeeKeypairs: [op],
      claimCoSigners: [op],
      fetchTimeoutMs: 5000,
      scanWindow: 256,
      statePath: null,
      ...overrides,
    };
  }
  function installFetch({ tip = 103, logs = [], depositResponses = [] }) {
    const submitted = [];
    const orig = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      if (String(url).endsWith("/bridge/deposit")) {
        submitted.push(JSON.parse(init.body));
        const r = depositResponses.shift() ??
          { ok: true, status: 200, body: { success: true, claim_id: "c1", external_height: 103 } };
        return { ok: r.ok, status: r.status, json: async () => r.body };
      }
      const req = JSON.parse(init.body);
      let result;
      if (req.method === "eth_blockNumber") result = "0x" + tip.toString(16);
      else if (req.method === "eth_getLogs") result = logs;
      else if (req.method === "eth_getBlockByNumber") {
        const n = Number.parseInt(req.params[0], 16);
        result = {
          number: req.params[0],
          timestamp: "0x" + (1700000000 + n).toString(16),
          stateRoot: "0x" + "33".repeat(32),
          receiptsRoot: "0x" + "44".repeat(32),
        };
      } else throw new Error("unexpected " + req.method);
      return { ok: true, status: 200, json: async () => ({ result }) };
    };
    return { submitted, restore: () => { globalThis.fetch = orig; } };
  }
  const depLog = (blk, txByte) => ({
    address: contractAddr,
    blockNumber: "0x" + blk.toString(16),
    transactionHash: "0x" + txByte.repeat(32),
    logIndex: "0x0",
    data: encodeDepositLogData(1000n, alice),
  });

  it("submits a continuous multi-header chain checkpoint+1..event", async () => {
    const cfg = mockCfg();
    const state = createRelayerState(cfg);
    const mock = installFetch({ tip: 103, logs: [depLog(103, "ab")] });
    try {
      const res = await pollOnce(cfg, state);
      assert.equal(res.processed, 1);
      assert.equal(state.nextBlock, 104);
      const headers = mock.submitted[0].light_client.headers;
      assert.deepEqual(headers.map((h) => h.height), [101, 102, 103]);
      assert.equal(headers[0].prev_hash, cfg.checkpointHash);
      for (let i = 1; i < headers.length; i++) {
        assert.equal(headers[i].prev_hash, externalHeaderHash("eth-sepolia", headers[i - 1]));
      }
      assert.equal(headers[0].events_root, externalEventsRoot("eth-sepolia", []));
    } finally { mock.restore(); }
  });

  it("persists state atomically and resumes without resubmitting", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "relayer-"));
    const statePath = path.join(dir, "state.json");
    const cfg = mockCfg({ statePath });
    let mock = installFetch({ tip: 102, logs: [depLog(102, "cd")] });
    try {
      await pollOnce(cfg, createRelayerState(cfg));
      assert.equal(mock.submitted.length, 1);
    } finally { mock.restore(); }
    // Restart: same logs visible again, nothing resubmitted.
    const resumed = loadRelayerState(statePath, cfg);
    assert.equal(resumed.nextBlock, 103);
    assert.equal(resumed.seenEventIds.size, 1);
    mock = installFetch({ tip: 102, logs: [depLog(102, "cd")] });
    try {
      const res = await pollOnce(cfg, resumed);
      assert.equal(res.processed, 0);
      assert.equal(mock.submitted.length, 0);
    } finally { mock.restore(); fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it("already-processed claim is an idempotent skip, not a wedge", async () => {
    const cfg = mockCfg();
    const state = createRelayerState(cfg);
    const mock = installFetch({
      tip: 101,
      logs: [depLog(101, "ef")],
      depositResponses: [{ ok: false, status: 400, body: { success: false, error: "bridge claim x already processed (replay rejected)" } }],
    });
    try {
      const res = await pollOnce(cfg, state);
      assert.equal(res.skippedProcessed, 1);
      assert.equal(state.nextBlock, 102);
      assert.equal(state.seenEventIds.size, 1);
    } finally { mock.restore(); }
  });

  it("env ints are capped and checkpoint rotation is verifiable", () => {
    assert.equal(parseEnvInt("X", "6", 6, 0, 100), 6);
    assert.throws(() => parseEnvInt("X", "abc", 6, 0, 100));
    assert.throws(() => parseEnvInt("X", "-1", 6, 0, 100));
    assert.throws(() => parseEnvInt("X", "101", 6, 0, 100));
    const cfg = mockCfg();
    const state = createRelayerState(cfg);
    const h101 = {
      height: 101, prev_hash: cfg.checkpointHash,
      events_root: externalEventsRoot("eth-sepolia", []),
      timestamp: 1700000101,
      state_root: "0x" + "33".repeat(32), receipts_root: "0x" + "44".repeat(32),
    };
    state.headers.set(101, h101);
    state.nextBlock = 102; state.lastHeaderHeight = 101;
    state.lastHeaderHash = externalHeaderHash("eth-sepolia", h101);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "relayer-"));
    const statePath = path.join(dir, "state.json");
    saveRelayerState(statePath, state);
    const rotated = mockCfg({ checkpointHeight: 101, checkpointHash: state.lastHeaderHash, startBlock: 102 });
    const resumed = loadRelayerState(statePath, rotated);
    assert.equal(resumed.checkpointHeight, 101);
    assert.equal(resumed.headers.size, 0);
    const forged = mockCfg({ checkpointHeight: 101, checkpointHash: "0x" + "99".repeat(32), startBlock: 102 });
    assert.throws(() => loadRelayerState(statePath, forged));
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
