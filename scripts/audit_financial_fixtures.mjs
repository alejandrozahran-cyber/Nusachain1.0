// Public deterministic test seeds and synthetic committee events only.
// No network I/O; caller uses an isolated CI node.
import { keypairFromSeed } from "../wallet-app/lib.mjs";
import { buildDepositPayload } from "../bridge-relayer/relayer.mjs";
import { keccak256, secp256k1Account, secp256k1SignDigest } from "../web3-client/index.mjs";

const CHAIN = 1313376900;
const EVM_SEED = Buffer.from("00".repeat(31) + "01", "hex");
const hex = b => "0x" + Buffer.from(b).toString("hex");
const uint = v => {
  const n = BigInt(v);
  if (n < 0n) throw new Error("negative integer");
  if (n === 0n) return Buffer.alloc(0);
  const h = n.toString(16);
  return Buffer.from(h.length % 2 ? "0" + h : h, "hex");
};
const frame = (payload, short, long) => payload.length < 56
  ? Buffer.concat([Buffer.from([short + payload.length]), payload])
  : Buffer.concat([Buffer.from([long + uint(payload.length).length]), uint(payload.length), payload]);
function rlp(v) {
  if (Array.isArray(v)) return frame(Buffer.concat(v.map(rlp)), 0xc0, 0xf7);
  const bytes = Buffer.isBuffer(v) ? v : uint(v);
  return bytes.length === 1 && bytes[0] < 0x80 ? bytes : frame(bytes, 0x80, 0xb7);
}
function contractTx(nonce, destination, data, chain = CHAIN) {
  const to = destination === "-" ? Buffer.alloc(0) : Buffer.from(destination.slice(2), "hex");
  if (to.length !== 0 && to.length !== 20) throw new Error("test destination length");
  const values = [BigInt(chain), BigInt(nonce), 47620n, 47620n, 1_000_000n,
    to, 0n, Buffer.from(data.replace(/^0x/, ""), "hex"), []];
  const unsigned = Buffer.concat([Buffer.from([2]), rlp(values)]);
  const { r, s, recoveryId } = secp256k1SignDigest(EVM_SEED, keccak256(unsigned));
  if (recoveryId > 1) throw new Error("unsupported recovery id");
  const raw = Buffer.concat([Buffer.from([2]), rlp([...values, recoveryId, r, s])]);
  return { raw: hex(raw), hash: hex(keccak256(raw)) };
}
function fixtures() {
  const alice = keypairFromSeed(Buffer.alloc(32, 1));
  const bob = keypairFromSeed(Buffer.alloc(32, 2));
  const val1 = keypairFromSeed(Buffer.alloc(32, 3));
  const committee = [21, 22].map(x => keypairFromSeed(Buffer.alloc(32, x)));
  const checkpoint = "0x" + "ab".repeat(32);
  const events = [
    { event_id: "ci-other-event", recipient: alice.address, amount: "1",
      source_chain: "Ethereum", asset: "USDC" },
    { event_id: "ci-deposit-event", recipient: bob.address, amount: "250000000",
      source_chain: "Ethereum", asset: "USDC" },
  ];
  function deposit(txId) {
    return buildDepositPayload({externalChainId: "ci-synthetic-evm", nusaChainId: CHAIN,
      checkpointPrevHash: checkpoint, blockHeight: 101, blockTimestamp: 1700000000,
      stateRoot: "0x" + "11".repeat(32), receiptsRoot: "0x" + "22".repeat(32),
      blockEvents: events, eventIndex: 1, txId,
      committeeKeypairs: committee, claimCoSigners: [alice, val1],
      operatorAddress: alice.address});
  }
  const valid = deposit("ci-deposit-1");
  const badProof = structuredClone(valid);
  badProof.light_client.merkle_proof[0].hash = "0x" + "ff".repeat(32);
  const oneSigner = structuredClone(valid);
  oneSigner.signatures.pop();
  return {alice: alice.address, bob: bob.address, val1: val1.address,
    evmSender: secp256k1Account(EVM_SEED).nusaAddress,
    evmHex: secp256k1Account(EVM_SEED).ethAddress,
    checkpoint, committee: committee.map(k => hex(k.publicKeyBytes)),
    valid, badProof, oneSigner, replay: deposit("ci-deposit-2")};
}
const args = process.argv.slice(2);
if (args[0] === "fixtures") console.log(JSON.stringify(fixtures()));
else if (args[0] === "evm" && args.length === 5) {
  console.log(JSON.stringify(contractTx(args[1], args[2], args[3], Number(args[4]))));
} else throw new Error("usage: fixtures | evm nonce destination data chain");
