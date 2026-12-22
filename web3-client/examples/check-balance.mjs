// Balance + sequence for an account (nusa1... or 0x...).
//   node examples/check-balance.mjs nusa1...
//   NUSA_RPC_URL=http://127.0.0.1:8545 node examples/check-balance.mjs 0x...
import { NusaClient, formatNusa, toEthAddress, toNusaAddress } from "../index.mjs";

const address = process.argv[2];
if (!address) {
  console.error("usage: node examples/check-balance.mjs <nusa1...|0x...>");
  process.exit(2);
}

const client = new NusaClient({
  rpcUrl: process.env.NUSA_RPC_URL || undefined,
  expectedChainId: process.env.NUSA_CHAIN_ID ? Number(process.env.NUSA_CHAIN_ID) : undefined,
});

try {
  const [native, wei, sequence] = await Promise.all([
    client.getBalanceNative(address),
    client.getBalanceWei(address),
    client.getSequence(address),
  ]);
  console.log(`account:  ${toNusaAddress(address)}`);
  console.log(`          ${toEthAddress(address)}`);
  console.log(`balance:  ${formatNusa(native)} ZRAX (${native} native base units, ${wei} wei)`);
  console.log(`sequence: ${sequence}`);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exitCode = 1;
}
