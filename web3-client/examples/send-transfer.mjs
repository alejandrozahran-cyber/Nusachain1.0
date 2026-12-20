// Send a native NUSA transfer, signed locally. The key comes from the
// environment only — never hardcode a key in a script or commit one.
//
// Ed25519 (native v1):
//   NUSA_PRIVATE_KEY_SEED_HEX=<64 hex chars> \
//     node examples/send-transfer.mjs <nusa1...|0x...> <amount in NUSA> [fee native units]
//
// secp256k1 (v3, Ethereum-style key):
//   NUSA_SECP256K1_PRIVATE_KEY_HEX=<64 hex chars> \
//     node examples/send-transfer.mjs <nusa1...|0x...> <amount in NUSA>
//
// Optional: NUSA_RPC_URL (default http://127.0.0.1:8545),
//           NUSA_CHAIN_ID (expected chain id, default mainnet 1313376900;
//           signing refuses to proceed if the node reports another chain).
import { NusaClient, formatNusa, keypairFromSeed, parseNusa } from "../index.mjs";

const [to, amountText, feeText] = process.argv.slice(2);
if (!to || !amountText) {
  console.error("usage: node examples/send-transfer.mjs <to> <amount NUSA> [fee native units]");
  process.exit(2);
}
const edSeedHex = process.env.NUSA_PRIVATE_KEY_SEED_HEX;
const secpKeyHex = process.env.NUSA_SECP256K1_PRIVATE_KEY_HEX;
if (!edSeedHex && !secpKeyHex) {
  console.error("set NUSA_PRIVATE_KEY_SEED_HEX (Ed25519 seed) or NUSA_SECP256K1_PRIVATE_KEY_HEX");
  process.exit(2);
}

const client = new NusaClient({
  rpcUrl: process.env.NUSA_RPC_URL || undefined,
  expectedChainId: process.env.NUSA_CHAIN_ID ? Number(process.env.NUSA_CHAIN_ID) : undefined,
});
const amountNative = parseNusa(amountText);

try {
  const result = secpKeyHex
    ? await client.sendEthTransfer({ privateKey: secpKeyHex, to, amountNative })
    : await client.sendTransfer({
        keypair: keypairFromSeed(Buffer.from(edSeedHex.replace(/^0x/, ""), "hex")),
        to,
        amountNative,
        ...(feeText !== undefined ? { feeNative: BigInt(feeText) } : {}),
      });
  console.log(`sent ${formatNusa(amountNative)} NUSA`);
  console.log(`from: ${result.fromNusa ?? result.from}`);
  console.log(`to:   ${result.toNusa ?? result.to}`);
  console.log(`hash: ${result.hash}`);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exitCode = 1;
}
