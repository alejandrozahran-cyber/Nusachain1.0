// Offline tests: node test.mjs  (also `npm test`)
// Mock-fetch JSON-RPC node + one real node:http round-trip. Signing
// vectors: wallet-app Ed25519 dev key (cross-checked vs Rust), the
// EIP-155 example transaction, and Keccak-256 known answers.
import assert from "node:assert";
import http from "node:http";
import {
  NusaClient, RpcError, ChainIdMismatchError,
  DEFAULT_CHAIN_ID, TESTNET_CHAIN_ID,
  parseNusa, formatNusa, nativeToWei, weiToNative,
  toHexQuantity, parseHexQuantity,
  toNusaAddress, toEthAddress, checksumEthAddress,
  keccak256, keypairFromSeed, buildSignedTx,
  secp256k1Account, buildEthTransferTx,
} from "./index.mjs";

let passed = 0;
const ok = (name) => { passed++; console.log(`ok ${passed} - ${name}`); };

// ------------------------------------------------------------ units/hex
assert.equal(parseNusa("1"), 1000000000000n);
assert.equal(parseNusa("1.5"), 1500000000000n);
assert.equal(parseNusa("0.000000000001"), 1n);
assert.throws(() => parseNusa("0.0000000000001"), /12 decimal/);
assert.throws(() => parseNusa("1e3"), TypeError);
assert.throws(() => parseNusa(1.5), TypeError);
assert.equal(formatNusa(1500000000000n), "1.5");
assert.equal(formatNusa(1000000000000n), "1");
assert.equal(formatNusa(1n), "0.000000000001");
assert.equal(formatNusa(0n), "0");
assert.equal(nativeToWei(1000000000000n), 1000000000000000000n); // 1 ZRAX = 10^18 wei
assert.equal(weiToNative(1000000000000000000n), 1000000000000n);
assert.throws(() => weiToNative(999999n), /below native precision/);
assert.equal(toHexQuantity(0n), "0x0");
assert.equal(toHexQuantity(1313376900), "0x4e488a84");
assert.equal(parseHexQuantity("0x4e488a84"), 1313376900n);
assert.throws(() => parseHexQuantity("0x"), TypeError);
assert.throws(() => parseHexQuantity("123"), TypeError);
ok("units, scaling and hex quantities");

// --------------------------------------------------------------- keccak
assert.equal(keccak256("").toString("hex"),
  "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
assert.equal(keccak256("abc").toString("hex"),
  "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
// Multi-block input (>136-byte rate), cross-checked length handling.
assert.equal(keccak256(Buffer.alloc(200, 0x61)).length, 32);
assert.notEqual(keccak256(Buffer.alloc(200, 0x61)).toString("hex"),
  keccak256(Buffer.alloc(199, 0x61)).toString("hex"));
ok("keccak-256 known answers");

// ------------------------------------------------- Ed25519 native signing
// Same dev key/vector as wallet-app/test.mjs (Rust gen_nusa_tx).
const kp = keypairFromSeed(Buffer.alloc(32, 1));
assert.equal(kp.address, "nusa1sdtp4kee3lv8lrn7mqe3hle0ew29wv7ve8g7mx");
const nativeTx = buildSignedTx(kp, { to: kp.address, amount: 10000n, fee: 1n, sequence: 0 });
assert.equal(nativeTx.raw,
  "0x014e488a8400000000000000000000000000000000000000000000000100000000000000000000000000002710" +
  "83561adb398fd87f8e7ed8331bff2fcb945733cc8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c" +
  "0000" +
  "1fb0ff1d81acb9f302f078fb165da214add5738540683b4851b48c5c170437fda4fecd6b883e4af5aaa8ba8153daeda6a2c6a9fef6cf49fcb35fde70eb41ab0b");
assert.equal(buildSignedTx(kp, { to: kp.address, amount: 10000n, fee: 1n, sequence: 0 }).raw,
  nativeTx.raw); // deterministic
assert.equal(toEthAddress(kp.address), "0x83561adb398fd87f8e7ed8331bff2fcb945733cc");
assert.equal(toNusaAddress("0x83561adb398fd87f8e7ed8331bff2fcb945733cc"), kp.address);
ok("Ed25519 signing determinism + address forms");

// ------------------------------------------------------ secp256k1 signing
// Private key 1 -> well-known address.
const acct1 = secp256k1Account("0x" + "00".repeat(31) + "01");
assert.equal(acct1.ethAddress, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
assert.equal(toEthAddress(acct1.nusaAddress), acct1.ethAddress.toLowerCase());
assert.equal(checksumEthAddress(acct1.ethAddress.toLowerCase()), acct1.ethAddress);

// EIP-155 example: key 0x4646..46, nonce 9, 20 gwei, 21000 gas,
// to 0x3535..35, value 1 ether (= 1 ZRAX = 10^12 native), chain id 1.
const eip155 = buildEthTransferTx("0x" + "46".repeat(32), {
  to: "0x3535353535353535353535353535353535353535",
  amountNative: 1000000000000n,
  nonce: 9,
  chainId: 1,
  type: 0,
  gasPrice: 20000000000n,
  gasLimit: 21000n,
});
assert.equal(eip155.signingHash,
  "0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
assert.equal(eip155.v, 37n);
assert.equal(eip155.r, "0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276");
assert.equal(eip155.s, "0x67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83");
assert.equal(eip155.raw,
  "0xf86c098504a817c800825208943535353535353535353535353535353535353535" +
  "880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276" +
  "a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83");
assert.equal(eip155.from.toLowerCase(), "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f");

// Type-2 (EIP-1559) on the real chain id: deterministic, typed prefix,
// hash is keccak of the raw payload, fee rules enforced locally.
const type2Args = {
  to: kp.address, amountNative: parseNusa("2.5"), nonce: 3n,
  chainId: DEFAULT_CHAIN_ID, type: 2,
};
const type2 = buildEthTransferTx("0x" + "00".repeat(31) + "01", type2Args);
assert.ok(type2.raw.startsWith("0x02"));
assert.equal(type2.from, acct1.ethAddress);
assert.equal(type2.toNusa, kp.address);
assert.equal(type2.valueWei, 2500000000000000000n);
assert.equal(type2.feeNative, 1000n);
assert.equal(type2.hash, "0x" + keccak256(Buffer.from(type2.raw.slice(2), "hex")).toString("hex"));
assert.equal(buildEthTransferTx("0x" + "00".repeat(31) + "01", type2Args).raw, type2.raw);
assert.throws(() => buildEthTransferTx("0x" + "00".repeat(31) + "01",
  { ...type2Args, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n }), /max fee too low/);
assert.throws(() => buildEthTransferTx("0x" + "00".repeat(31) + "01",
  { to: kp.address, valueWei: 1n, nonce: 0 }), /below native precision/);
assert.throws(() => buildEthTransferTx("0x" + "00".repeat(32),
  { to: kp.address, amountNative: 1n, nonce: 0 }), /out of range/);
ok("secp256k1 account, EIP-155 vector, EIP-1559 build");

// ------------------------------------------------------------ mock node
function mockNode(handlers) {
  const requests = [];
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init.body);
    requests.push(body);
    const handler = handlers[body.method];
    const payload = handler
      ? await handler(body.params, body)
      : { error: { code: -32601, message: "Method not found" } };
    const isError = payload && typeof payload === "object" && "error" in payload;
    assert.equal(init.headers["Accept-Encoding"], "identity");
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id,
      ...(isError ? { result: null, error: payload.error } : { result: payload }) }), { status: 200 });
  };
  return { requests, fetchImpl };
}

const BALANCE_NATIVE = 1500000000000n; // 1.5 ZRAX
const baseHandlers = {
  eth_chainId: () => toHexQuantity(DEFAULT_CHAIN_ID),
  net_version: () => String(DEFAULT_CHAIN_ID),
  web3_clientVersion: () => "ZaraX/1.0.0",
  net_listening: () => true,
  eth_syncing: () => false,
  eth_accounts: () => [],
  eth_blockNumber: () => "0x2a",
  eth_gasPrice: () => toHexQuantity(47620n),
  eth_maxPriorityFeePerGas: () => toHexQuantity(47620n),
  eth_getBalance: () => toHexQuantity(nativeToWei(BALANCE_NATIVE)),
  eth_getTransactionCount: () => "0x7",
  eth_estimateGas: () => "0x5208",
  eth_getCode: () => "0x",
  eth_getTransactionByHash: () => null,
  eth_getTransactionReceipt: () => null,
  eth_getBlockByNumber: () => ({ number: "0x2a", transactions: [] }),
  eth_getBlockByHash: () => null,
  eth_call: () => "0x" + "00".repeat(31) + "2a",
  eth_getStorageAt: () => "0x" + "00".repeat(31) + "2a",
  eth_createAccessList: (params) => ({
    accessList: [{ address: params[0].to, storageKeys: ["0x" + "00".repeat(32)] }],
    gasUsed: "0x61a8",
  }),
  eth_getLogs: () => [],
  nusa_getBalance: () => BALANCE_NATIVE.toString(),
  nusa_getSequence: () => "7",
  nusa_getMempoolSize: () => "3",
  nusa_getTx: () => null,
  nusa_getBlock: () => ({ height: 42, hash: "0xabc", prev_hash: "0xdef", ts: 1, tx_count: 0 }),
  nusa_getLatestBlock: () => ({ height: 42, hash: "0xabc", prev_hash: "0xdef", ts: 1, tx_count: 0 }),
  nusa_faucet: (params) => ({ address: params[0], amount: params[1] ?? "1000", balance: "1000" }),
  nusa_sendRawTx: () => "0x" + "11".repeat(32),
  eth_sendRawTransaction: () => "0x" + "22".repeat(32),
};

{
  const { requests, fetchImpl } = mockNode(baseHandlers);
  const client = new NusaClient({ fetchImpl });
  assert.equal(await client.getChainId(), DEFAULT_CHAIN_ID);
  assert.equal(await client.netVersion(), DEFAULT_CHAIN_ID);
  assert.equal(await client.clientVersion(), "ZaraX/1.0.0");
  assert.equal(await client.netListening(), true);
  assert.equal(await client.syncing(), false);
  assert.deepEqual(await client.accounts(), []);
  assert.equal(await client.blockNumber(), 42n);
  assert.equal(await client.gasPrice(), 47620n);
  assert.equal(await client.maxPriorityFeePerGas(), 47620n);
  // Balance scaling: eth side is wei (x10^6), nusa side is native units.
  assert.equal(await client.getBalanceWei(kp.address), 1500000000000000000n);
  assert.equal(await client.getBalanceNative(toEthAddress(kp.address)), BALANCE_NATIVE);
  assert.equal(await client.getTransactionCount(kp.address, "pending"), 7n);
  assert.equal(await client.getSequence(kp.address), 7n);
  assert.equal(await client.getMempoolSize(), 3n);
  assert.equal(await client.estimateGas({ to: kp.address, valueWei: nativeToWei(5n) }), 21000n);
  const estimateReq = requests.find((r) => r.method === "eth_estimateGas");
  assert.deepEqual(estimateReq.params, [{ to: kp.address, value: "0x4c4b40" }]);
  assert.equal(await client.getCode(kp.address), "0x");
  assert.equal(await client.ethCall({ to: kp.address, data: "0x1234" }), "0x" + "00".repeat(31) + "2a");
  assert.equal(await client.getStorageAt(kp.address, 0), "0x" + "00".repeat(31) + "2a");
  const traced = await client.createAccessList({ to: kp.address, data: "0x1234" });
  assert.deepEqual(traced.accessList, [{ address: kp.address, storageKeys: ["0x" + "00".repeat(32)] }]);
  assert.equal(traced.gasUsed, "0x61a8");
  assert.deepEqual(await client.getLogs({ address: kp.address }), []);
  assert.equal(await client.getTransactionByHash("0x" + "00".repeat(32)), null);
  assert.equal(await client.getTransactionReceipt("0x" + "00".repeat(32)), null);
  assert.equal((await client.getBlockByNumber(42)).number, "0x2a");
  assert.deepEqual(requests.find((r) => r.method === "eth_getBlockByNumber").params, ["0x2a", false]);
  assert.equal(await client.getBlockByHash("0x" + "00".repeat(32)), null);
  assert.equal(await client.getTx("0x" + "00".repeat(32)), null);
  assert.equal((await client.getBlock(42)).height, 42);
  assert.deepEqual(requests.find((r) => r.method === "nusa_getBlock").params, ["42"]);
  assert.equal((await client.getLatestBlock()).height, 42);
  const faucet = await client.faucet(toEthAddress(kp.address), 500n);
  assert.equal(faucet.address, kp.address); // converted to bech32 for nusa_*
  assert.deepEqual(requests.find((r) => r.method === "nusa_faucet").params, [kp.address, "500"]);
  await assert.rejects(() => client.getBalanceNative("not-an-address"), TypeError);
  await assert.rejects(() => client.getBlockByNumber("safe"), TypeError);
  ok("RPC encoding + balance scaling against mock node");
}

// Error surfacing: code/message/method preserved.
{
  const { fetchImpl } = mockNode(baseHandlers);
  const client = new NusaClient({ fetchImpl });
  await assert.rejects(() => client.call("eth_noSuchMethod", []), (err) => {
    assert.ok(err instanceof RpcError);
    assert.equal(err.method, "eth_noSuchMethod");
    return true;
  });
  await assert.rejects(() => client.call("nusa_tokenInfo"), (err) => {
    assert.equal(err.code, -32601);
    return true;
  });
  const httpClient = new NusaClient({
    fetchImpl: async () => new Response("nope", { status: 500 }),
  });
  await assert.rejects(() => httpClient.blockNumber(), (err) => {
    assert.ok(err instanceof RpcError);
    assert.equal(err.httpStatus, 500);
    return true;
  });
  const downClient = new NusaClient({
    rpcUrl: "http://127.0.0.1:9",
    fetchImpl: async () => { const e = new Error("fetch failed"); e.cause = { code: "ECONNREFUSED" }; throw e; },
  });
  await assert.rejects(() => downClient.blockNumber(), /ECONNREFUSED/);
  ok("JSON-RPC / HTTP / transport error surfacing");
}

// Reject mismatched response identities and unsafe body shapes, across
// concurrent calls with distinct ids. No external RPC or signing.
{
  for (const make of [
    b => ({ jsonrpc: "2.0", id: b.id + 1, result: "0x1" }),
    b => ({ jsonrpc: "2.0", id: String(b.id), result: "0x1" }),
    b => ({ jsonrpc: "1.0", id: b.id, result: "0x1" }),
    b => ({ result: "0x1" }),
    b => ({ jsonrpc: "2.0", id: b.id, result: "0x1", error: { code: -1, message: "fixture" } }),
  ]) {
    const c = new NusaClient({ fetchImpl: async (_url, init) =>
      new Response(JSON.stringify(make(JSON.parse(init.body))), { status: 200 }) });
    await assert.rejects(c.blockNumber(), /envelope/);
  }
  for (const raw of [
    b => '{"jsonrpc":"2.0","id":0,"id":'+b.id+',"result":"0x1"}',
    b => '{"jsonrpc":"2.0","id":'+b.id+',"result":{"x":1,"\\u0078":2}}',
    b => '{"jsonrpc":"2.0","id":'+b.id+',"result":1e309}',
  ]) {
    const c = new NusaClient({fetchImpl: async (_url, init) => new Response(raw(JSON.parse(init.body)))});
    await assert.rejects(c.call("fixture"), /valid JSON/);
  }
  const capped = new NusaClient({ fetchImpl: async () =>
    new Response("{}", { headers: { "content-length": String(32 * 1024 * 1024 + 1) } }) });
  await assert.rejects(capped.blockNumber(), /size/);
  const compressed = new NusaClient({ fetchImpl: async () =>
    new Response("{}", { headers: { "content-encoding": "gzip" } }) });
  await assert.rejects(compressed.blockNumber(), /encoding/);
  const c = new NusaClient({ fetchImpl: async (_url, init) => {
    const b = JSON.parse(init.body);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: b.id, result: b.id }));
  } });
  assert.deepEqual(await Promise.all([c.call("a"), c.call("b")]), [1, 2]);
  ok("correlated bounded JSON-RPC responses");
}

// sendTransfer: verifies chain, fetches sequence, submits exact raw tx.
{
  const { requests, fetchImpl } = mockNode(baseHandlers);
  const client = new NusaClient({ fetchImpl });
  const sent = await client.sendTransfer({
    keypair: kp, to: kp.address, amountNative: parseNusa("0.25"),
  });
  assert.equal(sent.hash, "0x" + "11".repeat(32));
  assert.equal(sent.sequence, 7n);
  assert.equal(sent.chainId, DEFAULT_CHAIN_ID);
  const expected = buildSignedTx(kp, {
    to: kp.address, amount: parseNusa("0.25"), fee: 1000n, sequence: 7,
    chainId: DEFAULT_CHAIN_ID,
  });
  assert.equal(sent.raw, expected.raw);
  assert.deepEqual(requests.map((r) => r.method),
    ["eth_chainId", "nusa_getSequence", "nusa_sendRawTx"]);
  assert.deepEqual(requests[2].params, [expected.raw]);
  ok("sendTransfer signs + submits via nusa_sendRawTx");
}

// sendEthTransfer: verifies chain, pending nonce, gas price from node.
{
  const { requests, fetchImpl } = mockNode(baseHandlers);
  const client = new NusaClient({ fetchImpl });
  const sent = await client.sendEthTransfer({
    privateKey: "0x" + "00".repeat(31) + "01",
    to: kp.address, amountNative: parseNusa("1"),
  });
  assert.equal(sent.hash, "0x" + "22".repeat(32));
  assert.equal(sent.nonce, 7n);
  assert.equal(sent.maxFeePerGas, 47620n);
  assert.deepEqual(requests.map((r) => r.method),
    ["eth_chainId", "eth_getTransactionCount", "eth_gasPrice", "eth_sendRawTransaction"]);
  assert.deepEqual(requests[1].params, [acct1.ethAddress, "pending"]);
  assert.deepEqual(requests[3].params, [sent.raw]);
  ok("sendEthTransfer signs + submits via eth_sendRawTransaction");
}

// Explicit local PQ policy must reject classical helpers and raw RPC
// submission paths before network activity. No actual funds or signer used.
{
  const { requests, fetchImpl } = mockNode(baseHandlers);
  const client = new NusaClient({fetchImpl, requirePq:true});
  const classic = buildSignedTx(kp, {to:kp.address, amount:1n, fee:1000n,
    sequence:7, chainId:DEFAULT_CHAIN_ID});
  const classicalCalls = [
    () => client.sendTransfer({keypair:kp,to:kp.address,amountNative:1n}),
    () => client.sendEthTransfer({privateKey:"0x"+"00".repeat(31)+"01",to:kp.address,amountNative:1n}),
    () => client.sendRawTx(classic.raw),
    () => client.sendRawTransaction("0x01"),
    () => client.sendTx({version:4}),
    () => client.call("nusa_sendRawTx",[classic.raw]),
    () => client.call("eth_sendRawTransaction",["0x01"]),
    () => client.call("nusa_sendTx",[{version:4}]),
    () => client.call("eth_sendTransaction",[]),
    () => client.call("nusa_sendRawTx",["0x04"]),
    () => client.call("nusa_sendRawTx",["0x04"+TESTNET_CHAIN_ID.toString(16).padStart(8,"0")]),
    () => client.call("nusa_sendRawTx",{0:"0x04"}),
  ];
  for(const attempt of classicalCalls) await assert.rejects(attempt,/PQ-required/);
  assert.equal(requests.length,0);
  assert.throws(() => new NusaClient({fetchImpl, requirePq:"true"}), /requirePq/);
  assert.throws(() => new NusaClient({fetchImpl, requirePq:true, expectedChainId:null}), /expectedChainId/);
  assert.equal(await client.getChainId(),DEFAULT_CHAIN_ID);
  assert.equal(await client.getBalanceNative(kp.address),BALANCE_NATIVE);
  ok("explicit PQ policy rejects classical signing and raw RPC locally");
}

// Chain-id mismatch: refusal before signing, nothing submitted.
{
  const handlers = { ...baseHandlers, eth_chainId: () => toHexQuantity(TESTNET_CHAIN_ID) };
  const { requests, fetchImpl } = mockNode(handlers);
  const client = new NusaClient({ fetchImpl }); // expects mainnet
  await assert.rejects(
    () => client.sendTransfer({ keypair: kp, to: kp.address, amountNative: 1n }),
    (err) => {
      assert.ok(err instanceof ChainIdMismatchError);
      assert.equal(err.expected, DEFAULT_CHAIN_ID);
      assert.equal(err.actual, TESTNET_CHAIN_ID);
      return true;
    });
  await assert.rejects(
    () => client.sendEthTransfer({
      privateKey: "0x" + "00".repeat(31) + "01", to: kp.address, amountNative: 1n }),
    ChainIdMismatchError);
  assert.deepEqual(requests.map((r) => r.method), ["eth_chainId", "eth_chainId"]);
  // Pinning the expected testnet id makes the same node acceptable.
  const testnetClient = new NusaClient({ fetchImpl, expectedChainId: TESTNET_CHAIN_ID });
  const sent = await testnetClient.sendTransfer({
    keypair: kp, to: kp.address, amountNative: 1n, sequence: 7,
  });
  assert.equal(sent.chainId, TESTNET_CHAIN_ID);
  ok("chain-id mismatch refusal (both signing paths)");
}

// Real HTTP round-trip through node:http + global fetch.
{
  const server = http.createServer((req, res) => {
    let data = "";
    req.on("data", (chunk) => { data += chunk; });
    req.on("end", () => {
      const body = JSON.parse(data);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id,
        result: body.method === "eth_chainId" ? toHexQuantity(DEFAULT_CHAIN_ID) : "0x1" }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const client = new NusaClient({ rpcUrl: `http://127.0.0.1:${server.address().port}` });
    assert.equal(await client.getChainId(), DEFAULT_CHAIN_ID);
    assert.equal(await client.blockNumber(), 1n);
  } finally {
    server.close();
  }
  ok("real HTTP round-trip");
}

// The default real HTTP client must not trust a redirected chain identity.
for (const status of [302, 307, 308]) {
  let redirected = 0;
  const sink = http.createServer((req, res) => {
    redirected++;
    req.resume();
    res.end(JSON.stringify({ result: toHexQuantity(DEFAULT_CHAIN_ID) }));
  });
  await new Promise(r => sink.listen(0, "127.0.0.1", r));
  const node = http.createServer((req, res) => {
    req.resume();
    res.writeHead(status, { Location: `http://127.0.0.1:${sink.address().port}` });
    res.end();
  });
  await new Promise(r => node.listen(0, "127.0.0.1", r));
  try {
    const client = new NusaClient({ rpcUrl: `http://127.0.0.1:${node.address().port}`, timeoutMs: 2000 });
    await assert.rejects(client.getChainId(), RpcError);
    assert.equal(redirected, 0);
  } finally {
    await Promise.all([new Promise(r => node.close(r)), new Promise(r => sink.close(r))]);
  }
}
ok("real HTTP redirects fail closed");
console.log(`\n${passed} test groups passed`);

// Local-only diagnostic privacy fixture, including a real closed loopback RPC.
await import("./rpc-diagnostic-review.test.mjs");
