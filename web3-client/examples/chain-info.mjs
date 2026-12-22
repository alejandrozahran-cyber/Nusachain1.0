// Chain info from a running node.
//   NUSA_RPC_URL=http://127.0.0.1:8545 node examples/chain-info.mjs
import { NusaClient, WALLET_FIXED_FEE_NATIVE, formatNusa } from "../index.mjs";

const client = new NusaClient({
  rpcUrl: process.env.NUSA_RPC_URL || undefined,
  expectedChainId: process.env.NUSA_CHAIN_ID ? Number(process.env.NUSA_CHAIN_ID) : undefined,
});

try {
  const [chainId, netVersion, clientVersion, blockNumber, gasPrice, mempool, latest] =
    await Promise.all([
      client.getChainId(),
      client.netVersion(),
      client.clientVersion(),
      client.blockNumber(),
      client.gasPrice(),
      client.getMempoolSize(),
      client.getLatestBlock(),
    ]);
  console.log(`client:      ${clientVersion}`);
  console.log(`chain id:    ${chainId} (net_version ${netVersion})`);
  console.log(`block:       ${blockNumber}`);
  console.log(`gas price:   ${gasPrice} wei (covers the fixed ${formatNusa(WALLET_FIXED_FEE_NATIVE)} ZRAX wallet-transfer fee at 21000 gas)`);
  console.log(`mempool:     ${mempool} tx`);
  console.log(`latest:      ${latest ? `#${latest.height} ${latest.hash} (${latest.tx_count} tx)` : "none"}`);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exitCode = 1;
}
