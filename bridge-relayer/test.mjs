import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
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
  serializeRelayerState,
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
  const topic = "0x" + "dd".repeat(32);
  const blockHash = (n) => "0x" + n.toString(16).padStart(64, "0");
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
      depositEventTopic0: topic,
      operatorKeypair: op,
      committeeKeypairs: [op],
      claimCoSigners: [op],
      fetchTimeoutMs: 5000,
      scanWindow: 256,
      statePath: null,
      ...overrides,
    };
  }
  const depositReceipt = payload => ({
    success: true, claim_id: "eth-sepolia:" + payload.light_client.event.event_id,
    tx_id: payload.tx_id, asset: payload.asset, amount: payload.amount,
    to_address: payload.to_address, external_height: payload.light_client.event_height,
  });
  const completedTransaction = payload => ({
    id: payload.tx_id, status: "Completed", from_chain: "Ethereum", to_chain: "ZRAX",
    from_address: payload.light_client.event.event_id, to_address: payload.to_address,
    token: payload.asset, amount: payload.amount, fee: "0",
  });
  function installFetch({ tip = 103, logs = [], depositResponses = [], transactionResponses = [], blockOverrides = {}, evmEnvelope = null }) {
    const submitted = [];
    const reads = [];
    const orig = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      assert.equal(init.redirect, "error");
      assert.equal(init.headers["accept-encoding"], "identity");
      if (String(url).endsWith("/bridge/deposit")) {
        const payload = JSON.parse(init.body);
        submitted.push(payload);
        const r = depositResponses.shift() ?? { status: 200, body: depositReceipt(payload) };
        return new Response(r.raw ? r.raw(payload) : JSON.stringify(typeof r.body === "function" ? r.body(payload) : r.body),
          { status: r.status });
      }
      if (String(url).includes("/bridge/transaction/")) {
        assert.equal(init.method, "GET");
        const payload = submitted.at(-1);
        reads.push(String(url));
        assert.equal(String(url), "http://nusa.invalid/bridge/transaction/" + encodeURIComponent(payload.tx_id));
        const r = transactionResponses.shift() ?? { status: 200, body: completedTransaction(payload) };
        return new Response(JSON.stringify(typeof r.body === "function" ? r.body(payload) : r.body),
          { status: r.status });
      }
      const req = JSON.parse(init.body);
      let result;
      if (req.method === "eth_blockNumber") result = "0x" + tip.toString(16);
      else if (req.method === "eth_getLogs") result = logs;
      else if (req.method === "eth_getBlockByNumber") {
        const n = Number.parseInt(req.params[0], 16);
        result = {
          number: req.params[0],
          hash: blockHash(n),
          parentHash: blockHash(n - 1),
          timestamp: "0x" + (1700000000 + n).toString(16),
          stateRoot: "0x" + "33".repeat(32),
          receiptsRoot: "0x" + "44".repeat(32),
          ...(blockOverrides[n] || {}),
        };
      } else throw new Error("unexpected " + req.method);
      return new Response(JSON.stringify(evmEnvelope ? evmEnvelope(req, result) :
        { jsonrpc: "2.0", id: req.id, result }), { status: 200 });
    };
    return { submitted, reads, restore: () => { globalThis.fetch = orig; } };
  }
  const depLog = (blk, txByte) => ({
    address: contractAddr,
    blockNumber: "0x" + blk.toString(16),
    transactionHash: "0x" + txByte.repeat(32),
    blockHash: blockHash(blk),
    logIndex: "0x0",
    topics: [topic],
    removed: false,
    data: encodeDepositLogData(1000n, alice),
  });

  it("rejects redirected EVM observations without advancing", async () => {
    for (const status of [302, 307, 308]) {
      let redirected = 0;
      const sink = http.createServer((req, res) => {
        redirected++;
        req.resume();
        res.end(JSON.stringify({ result: "0x64" }));
      });
      await new Promise(r => sink.listen(0, "127.0.0.1", r));
      const node = http.createServer((req, res) => {
        req.resume();
        res.writeHead(status, { Location: `http://127.0.0.1:${sink.address().port}` });
        res.end();
      });
      await new Promise(r => node.listen(0, "127.0.0.1", r));
      try {
        const cfg = mockCfg({ dryRun: true, evmRpcUrl: `http://127.0.0.1:${node.address().port}` });
        const state = createRelayerState(cfg);
        await assert.rejects(pollOnce(cfg, state), /fetch failed|redirect/);
        assert.equal(state.nextBlock, cfg.startBlock);
        assert.equal(redirected, 0);
      } finally {
        await Promise.all([new Promise(r => node.close(r)), new Promise(r => sink.close(r))]);
      }
    }
  });

  it("bounds actual loopback EVM bodies before cursor mutation", async () => {
    for (const kind of ["declared-over", "chunked-over", "compressed", "valid"]) {
      const node = http.createServer((req, res) => {
        req.resume();
        assert.equal(req.headers["accept-encoding"], "identity");
        if (kind === "declared-over") {
          res.writeHead(200, { "content-length": 32 * 1024 * 1024 + 1 });
          res.end();
        } else if (kind === "chunked-over") {
          const chunk = Buffer.alloc(1024 * 1024, 120);
          let remaining = 33;
          const sendMore = () => {
            for (; remaining > 0 && !res.destroyed; ) {
              remaining--;
              if (!res.write(chunk)) { res.once("drain", sendMore); return; }
            }
            if (!res.destroyed) res.end();
          };
          sendMore();
        } else if (kind === "compressed") {
          res.writeHead(200, { "content-encoding": "gzip" });
          res.end("not a compressed response");
        } else {
          res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x64" }));
        }
      });
      await new Promise(r => node.listen(0, "127.0.0.1", r));
      try {
        const cfg = mockCfg({ dryRun: true, evmRpcUrl: `http://127.0.0.1:${node.address().port}` });
        const state = createRelayerState(cfg);
        if (kind === "valid") {
          const result = await pollOnce(cfg, state);
          assert.equal(result.processed, 0);
        } else {
          await assert.rejects(pollOnce(cfg, state), /response|terminated|fetch failed/);
        }
        assert.equal(state.nextBlock, cfg.startBlock);
        assert.equal(state.seenEventIds.size, 0);
      } finally {
        node.closeAllConnections();
        await new Promise(r => node.close(r));
      }
    }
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

  it("duplicate transaction ID or exact replay is skipped only after matching committed state", async () => {
    for (const error of ["Transaction ID already exists",
      "bridge claim eth-sepolia:0x" + "ef".repeat(32) + ":0 already processed (replay rejected)"]) {
      const cfg = mockCfg();
      const state = createRelayerState(cfg);
      const mock = installFetch({
        tip: 101, logs: [depLog(101, "ef")],
        depositResponses: [{ status: 200, body: { success: false, error } }],
      });
      try {
        const res = await pollOnce(cfg, state);
        assert.equal(res.skippedProcessed, 1);
        assert.equal(mock.reads.length, 1);
        assert.equal(state.nextBlock, 102);
        assert.equal(state.seenEventIds.size, 1);
      } finally { mock.restore(); }
    }
  });

  it("replay without matching completed transaction must not advance", async () => {
    const cfg = mockCfg();
    const state = createRelayerState(cfg);
    const mock = installFetch({
      tip: 101, logs: [depLog(101, "ef")],
      depositResponses: [{ status: 200, body: { success: false, error: "Transaction ID already exists" } }],
      transactionResponses: [{ status: 200, body: { id: "other", status: "Completed" } }],
    });
    try {
      await assert.rejects(pollOnce(cfg, state), /completion not verified/);
      assert.equal(mock.reads.length, 1);
      assert.equal(state.nextBlock, 101);
      assert.equal(state.seenEventIds.size, 0);
    } finally { mock.restore(); }
  });

  it("pending or malformed deposit response cannot finalize a claim", async () => {
    for (const body of [{ status: 202, body: { success: true, pending: true } },
      { status: 200, body: { success: true, tx_id: "other" } }]) {
      const cfg = mockCfg();
      const state = createRelayerState(cfg);
      const mock = installFetch({ tip: 101, logs: [depLog(101, "ef")], depositResponses: [body] });
      try {
        await assert.rejects(pollOnce(cfg, state), /completion not verified/);
        assert.equal(state.nextBlock, 101);
        assert.equal(state.seenEventIds.size, 0);
      } finally { mock.restore(); }
    }
  });

  it("duplicate success field cannot advance a synthetically valid deposit receipt", async () => {
    const cfg=mockCfg();
    const state=createRelayerState(cfg);
    const mock=installFetch({tip:101,logs:[depLog(101,"ef")],depositResponses:[
      {status:200,raw:payload=>'{"success":false,'+JSON.stringify(depositReceipt(payload)).slice(1)}
    ]});
    try {
      await assert.rejects(pollOnce(cfg,state), /valid JSON/);
      assert.equal(mock.submitted.length,1);
      assert.equal(state.nextBlock,101);
      assert.equal(state.seenEventIds.size,0);
    } finally {mock.restore();}
  });

  it("requires exact values in deposit and replay completion receipts", async () => {
    const cases = [
      ["direct", { success: "false" }], ["direct", { tx_id: "other" }],
      ["direct", { claim_id: "other" }], ["direct", { external_height: 102 }],
      ["direct", { amount: "1" }], ["direct", { asset: "USDT" }],
      ["direct", { to_address: "other" }], ["direct", { pending: "true" }],
      ["direct", { error: null }],
      ["replay", { amount: "1" }], ["replay", { token: "USDT" }],
      ["replay", { from_address: "other" }], ["replay", { to_address: "other" }],
      ["replay", { from_chain: "Polygon" }], ["replay", { status: "Pending" }],
      ["replay", { fee: "1" }],
    ];
    for (const [mode, override] of cases) {
      const cfg = mockCfg();
      const state = createRelayerState(cfg);
      const mock = installFetch({
        tip: 101, logs: [depLog(101, "ef")],
        depositResponses: [{ status: 200, body: mode === "direct" ?
          payload => ({ ...depositReceipt(payload), ...override }) :
          { success: false, error: "Transaction ID already exists" } }],
        transactionResponses: mode === "replay" ?
          [{ status: 200, body: payload => ({ ...completedTransaction(payload), ...override }) }] : [],
      });
      try {
        await assert.rejects(pollOnce(cfg, state), /completion not verified/);
        assert.equal(state.nextBlock, 101);
        assert.equal(state.seenEventIds.size, 0);
      } finally { mock.restore(); }
    }
  });

  it("uncorrelated EVM response envelope cannot advance", async () => {
    for (const envelope of [(req, result) => ({ result }),
      (req, result) => ({ jsonrpc: "2.0", id: req.id + 1, result }),
      (req, result) => ({ jsonrpc: "2.0", id: String(req.id), result })]) {
      const cfg = mockCfg();
      const state = createRelayerState(cfg);
      const mock = installFetch({ tip: 101, logs: [], evmEnvelope: envelope });
      try {
        await assert.rejects(pollOnce(cfg, state), /invalid EVM JSON-RPC response envelope/);
        assert.equal(state.nextBlock, 101);
        assert.equal(mock.submitted.length, 0);
      } finally { mock.restore(); }
    }
  });

  for (const [label, body] of [
    ["wrong claim", { success: true, claim_id: "other-claim", external_height: 101 }],
    ["truthy nonboolean", { success: "false", claim_id: "other-claim", external_height: 101 }],
    ["unrelated replay text", { success: false, error: "bridge claim unrelated already processed (replay rejected)" }],
  ]) {
    it("refuses " + label + " without marking the event complete", async () => {
      const cfg = mockCfg();
      const state = createRelayerState(cfg);
      const mock = installFetch({ tip: 101, logs: [depLog(101, "ef")],
        depositResponses: [{ ok: true, status: 200, body }] });
      try {
        await assert.rejects(pollOnce(cfg, state));
        assert.equal(state.nextBlock, 101);
        assert.equal(state.seenEventIds.size, 0);
      } finally { mock.restore(); }
    });
  }

  it("bad deposit log prevents all submissions and cursor persistence, corrected batch retries", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "relayer-invalid-"));
    const statePath = path.join(dir, "state.json");
    const cfg = mockCfg({ statePath });
    const state = createRelayerState(cfg);
    saveRelayerState(statePath, state);
    const before = fs.readFileSync(statePath, "utf8");
    const good = depLog(101, "ab");
    const corrected = depLog(103, "cd");
    const invalid = { ...corrected, data: "0x" };
    let mock = installFetch({ logs: [good, invalid] });
    try {
      await assert.rejects(pollOnce(cfg, state), /invalid selected deposit log; not advancing/);
      assert.equal(mock.submitted.length, 0);
      assert.equal(serializeRelayerState(state) + "\n", before);
      assert.equal(fs.readFileSync(statePath, "utf8"), before);
      mock.restore();
      mock = installFetch({ logs: [good, corrected] });
      const res = await pollOnce(cfg, state);
      assert.equal(res.processed, 2);
      assert.equal(mock.submitted.length, 2);
      assert.equal(state.nextBlock, 104);
      assert.equal(loadRelayerState(statePath, cfg).seenEventIds.size, 2);
    } finally {
      mock.restore();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects wrong-topic, removed, duplicate and malformed log identities", async () => {
    const cfg = mockCfg();
    const good = depLog(101, "ab");
    const late = depLog(103, "cd");
    const cases = [
      [good, { ...late, topics: ["0x" + "ee".repeat(32)] }],
      [good, { ...late, removed: true }],
      [good, good],
      [good, { ...good, transactionHash: "0x" + "dd".repeat(32) }],
      [good, { ...late, logIndex: "0x0junk" }],
      [good, { ...late, logIndex: undefined }],
      [good, { ...late, blockNumber: "0x10000000000000000" }],
      [good, { ...late, args: { amount: "1000", recipient: alice } }],
      [good, { ...late, blockNumber: "0x68" }],
    ];
    for (const logs of cases) {
      const state = createRelayerState(cfg);
      const before = serializeRelayerState(state);
      const mock = installFetch({ logs });
      try {
        await assert.rejects(pollOnce(cfg, state), /invalid selected deposit log; not advancing/);
        assert.equal(mock.submitted.length, 0);
        assert.equal(serializeRelayerState(state), before);
      } finally { mock.restore(); }
    }
  });

  it("preflights EVM block hashes before signing or advancing any height", async () => {
    const cfg = mockCfg();
    const state = createRelayerState(cfg);
    const before = serializeRelayerState(state);
    const mock = installFetch({
      logs: [depLog(101, "ab"), { ...depLog(103, "cd"), blockHash: blockHash(102) }],
    });
    try {
      await assert.rejects(pollOnce(cfg, state), /blockHash mismatch/);
      assert.equal(mock.submitted.length, 0);
      assert.equal(serializeRelayerState(state), before);
    } finally { mock.restore(); }
  });

  it("rejects discontinuous EVM parent hashes before any claim", async () => {
    const cfg = mockCfg();
    const state = createRelayerState(cfg);
    const before = serializeRelayerState(state);
    const mock = installFetch({
      logs: [depLog(101, "ab"), depLog(103, "cd")],
      blockOverrides: { 103: { parentHash: blockHash(100) } },
    });
    try {
      await assert.rejects(pollOnce(cfg, state), /discontinuous block hashes/);
      assert.equal(mock.submitted.length, 0);
      assert.equal(serializeRelayerState(state), before);
    } finally { mock.restore(); }
  });

  it("requires explicit event topic for live relaying", async () => {
    const cfg = mockCfg({ depositEventTopic0: "" });
    const state = createRelayerState(cfg);
    const before = serializeRelayerState(state);
    const mock = installFetch({ logs: [depLog(101, "ab")] });
    try {
      await assert.rejects(pollOnce(cfg, state), /DEPOSIT_EVENT_TOPIC0 is required/);
      assert.equal(mock.submitted.length, 0);
      assert.equal(serializeRelayerState(state), before);
    } finally { mock.restore(); }
  });

  it("state save never follows a predictable temporary symlink", () => {
    if(process.platform!=="linux")return;
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"relayer-state-review-"));
    try {
      const dest=path.join(dir,"state.json"),sentinel=path.join(dir,"unrelated");
      fs.writeFileSync(sentinel,"disposable sentinel",{mode:0o600});
      fs.symlinkSync(sentinel,dest+".tmp-"+process.pid);
      const cfg=mockCfg(),state=createRelayerState(cfg);
      saveRelayerState(dest,state);
      assert.equal(fs.readFileSync(sentinel,"utf8"),"disposable sentinel");
      assert.equal(fs.lstatSync(dest).isFile(),true);
      assert.equal(fs.lstatSync(dest).mode&0o777,0o600);
    } finally {fs.rmSync(dir,{recursive:true,force:true});}
  });
  it("state loader refuses symlinks including dangling links", () => {
    if(process.platform!=="linux")return;
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"relayer-state-review-"));
    try{
      const cfg=mockCfg(),state=createRelayerState(cfg),real=path.join(dir,"real.json");
      fs.writeFileSync(real,serializeRelayerState(state),{mode:0o600});
      const alias=path.join(dir,"alias.json"),dangling=path.join(dir,"dangling.json");
      fs.symlinkSync(real,alias);fs.symlinkSync(path.join(dir,"missing.json"),dangling);
      assert.throws(()=>loadRelayerState(alias,cfg));
      assert.throws(()=>loadRelayerState(dangling,cfg));
      assert.equal(fs.readFileSync(real,"utf8"),serializeRelayerState(state));
    }finally{fs.rmSync(dir,{recursive:true,force:true});}
  });
  it("state save refuses an existing symlink instead of replacing its directory entry",()=>{
    if(process.platform!=="linux")return;
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"relayer-state-review-"));
    try{
      const cfg=mockCfg(),state=createRelayerState(cfg),real=path.join(dir,"real.txt"),alias=path.join(dir,"state.json");
      fs.writeFileSync(real,"untouched",{mode:0o600});fs.symlinkSync(real,alias);
      assert.throws(()=>saveRelayerState(alias,state));
      assert.equal(fs.lstatSync(alias).isSymbolicLink(),true);
      assert.equal(fs.readFileSync(real,"utf8"),"untouched");
    }finally{fs.rmSync(dir,{recursive:true,force:true});}
  });
  it("oversized or malformed UTF-8 local state fails without replacing original",()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"relayer-state-review-"));
    try{
      const cfg=mockCfg(),state=createRelayerState(cfg),dest=path.join(dir,"state.json");
      const valid=serializeRelayerState(state);
      const huge=Buffer.from(valid+" ".repeat(4*1024*1024));fs.writeFileSync(dest,huge);
      assert.throws(()=>loadRelayerState(dest,cfg));assert.deepEqual(fs.readFileSync(dest),huge);
      const malformed=Buffer.concat([Buffer.from(valid.slice(0,-1)+',"extra":"'),Buffer.from([255]),Buffer.from('"}')]);
      fs.writeFileSync(dest,malformed);
      assert.throws(()=>loadRelayerState(dest,cfg));assert.deepEqual(fs.readFileSync(dest),malformed);
    }finally{fs.rmSync(dir,{recursive:true,force:true});}
  });
  it("FIFO state input is refused without blocking",()=>{
    if(process.platform!=="linux")return;
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"relayer-state-review-"));
    try{
      const f=path.join(dir,"pipe");assert.equal(spawnSync("mkfifo",[f]).status,0);
      const cfg={externalChainId:"fixture",checkpointHeight:100,checkpointHash:"0x"+"11".repeat(32),startBlock:101};
      const code='import {loadRelayerState} from '+JSON.stringify(new URL("./relayer.mjs",import.meta.url).href)+';try{loadRelayerState(process.argv[1],'+JSON.stringify(cfg)+');process.exit(0)}catch{process.exit(1)}';
      const r=spawnSync(process.execPath,["--input-type=module","-e",code,f],{timeout:1500,stdio:"ignore",env:{PATH:process.env.PATH}});
      assert.equal(r.error,undefined);assert.equal(r.status,1);
    }finally{fs.rmSync(dir,{recursive:true,force:true});}
  });
  it("full supported cache and recent event set fit the file budget and round-trip",()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"relayer-state-review-"));
    try{
      const cfg=mockCfg(),state=createRelayerState(cfg),dest=path.join(dir,"state.json");
      for(let height=cfg.checkpointHeight+1;height<=cfg.checkpointHeight+1024;height++){
        const header={height,prev_hash:state.lastHeaderHash,events_root:externalEventsRoot(cfg.externalChainId,[]),
          timestamp:1700000000+height,state_root:"0x"+"33".repeat(32),receipts_root:"0x"+"44".repeat(32)};
        state.headers.set(height,header);state.lastHeaderHeight=height;
        state.lastHeaderHash=externalHeaderHash(cfg.externalChainId,header);state.nextBlock=height+1;
      }
      for(let i=0;i<10000;i++)state.seenEventIds.add("0x"+i.toString(16).padStart(64,"0")+":"+i);
      saveRelayerState(dest,state);
      assert.ok(fs.statSync(dest).size<4*1024*1024);
      const before=fs.readFileSync(dest);
      const recovered=loadRelayerState(dest,cfg);
      assert.equal(serializeRelayerState(recovered),serializeRelayerState(state));
      assert.equal(recovered.headers.size,1024);assert.equal(recovered.seenEventIds.size,10000);
      state.seenEventIds.add("x".repeat(4*1024*1024));
      assert.throws(()=>saveRelayerState(dest,state));
      assert.deepEqual(fs.readFileSync(dest),before);
    }finally{fs.rmSync(dir,{recursive:true,force:true});}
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


describe("relayer CLI explicit PQ policy", () => {
  const cli = fileURLToPath(new URL("./relayer.mjs", import.meta.url));
  it("refuses classical startup before seed parsing or state access in both modes", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "relayer-pq-test-"));
    try {
      const statePath = path.join(dir, "fixture.json");
      const sentinel = "synthetic state sentinel: not valid JSON";
      fs.writeFileSync(statePath, sentinel, { mode: 0o600 });
      for (const value of ["true", " TRUE ", "", "yes", "0"]) {
        for (const dryRun of ["true", "false"]) {
          for (const seed of ["invalid seed", "11".repeat(32)]) {
            // Do not inherit RPC URLs, credentials, or external configuration.
            const env = { PATH: process.env.PATH || "", NUSA_REQUIRE_PQ: value,
              DRY_RUN: dryRun, OPERATOR_SEED_HEX: seed,
              COMMITTEE_SEEDS_HEX: "22".repeat(32),
              EVM_BRIDGE_CONTRACTS: "0x" + "aa".repeat(20) + "=USDC",
              DEPOSIT_EVENT_TOPIC0: "0x" + "bb".repeat(32),
              EVM_RPC_URL: "http://127.0.0.1:1", NUSA_RPC_URL: "http://127.0.0.1:1",
              RELAYER_STATE_PATH: statePath };
            const result = spawnSync(process.execPath, [cli], { env, cwd: dir,
              encoding: "utf8", timeout: 2000 });
            assert.equal(result.status, 1, String(result.error || result.stderr));
            assert.match(result.stderr, /NUSA_REQUIRE_PQ/);
            assert.doesNotMatch(result.stderr, /Ed25519 seed must|Poll error|fixture.json/);
            assert.doesNotMatch(result.stdout, /Starting|Resuming/);
            assert.equal(fs.readFileSync(statePath, "utf8"), sentinel);
          }
        }
      }
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
  it("retains classical configuration parsing only when absent or explicit false", () => {
    for (const policy of [undefined, "false", " FALSE "]) {
      const env = { PATH: process.env.PATH || "", OPERATOR_SEED_HEX: "invalid seed" };
      if (policy !== undefined) env.NUSA_REQUIRE_PQ = policy;
      const result = spawnSync(process.execPath, [cli], { env, encoding: "utf8", timeout: 2000 });
      assert.equal(result.status, 1);
      assert.match(result.stderr, /Ed25519 seed must be 32-byte hex/);
      assert.doesNotMatch(result.stdout, /Starting|Resuming/);
    }
  });
});
