# ZaraX web3 client

Zero-dependency Node.js client (supported runtime: 24.24.0 LTS or a later
24.x security patch) for the ZaraX JSON-RPC
surface, revived 2026-12-20 from the quarantined legacy scripts
(`archive/README.md` §4). The old scripts (axios/ethers/web3, no signing,
stale methods like `nusa_tokenInfo`, a fake `deploy-contract`) are gone;
this is a single ESM library, `index.mjs`, using only Node built-ins and
`fetch`. Native Ed25519 signing reuses `../wallet-app/lib.mjs`.

**Native transfers plus EVM.** Contract deployment/calls work via
locally signed raw txs (`eth_sendRawTransaction`); `eth_call`,
`eth_estimateGas`, `eth_getCode`, `eth_getStorageAt`, `eth_getLogs`
and `eth_createAccessList` (tracing, batch 77) are live. Still no
`eth_sendTransaction` and no unlocked accounts (`eth_accounts` is
always `[]`).

## Units

| Unit | Meaning |
|---|---|
| native base unit | smallest on-chain unit; **1 ZRAX = 10^12** |
| wei (eth adapter) | native base units × 10^6, so 1 ZRAX = 10^18 wei |

Amounts in this library are `BigInt` native base units unless a name
says `Wei` or `ZaraX`. Helpers: `parseNusa("1.5") -> 1500000000000n`,
`formatNusa(1500000000000n) -> "1.5"`, `nativeToWei`, `weiToNative`
(throws below native precision, like the node).

Accounts have two forms of the same 20 bytes: `nusa1...` (bech32) and
`0x...`. `toNusaAddress` / `toEthAddress` convert; most methods accept
either form.

## Usage

```js
import { NusaClient, parseNusa, formatNusa, keypairFromSeed } from "./index.mjs";

const client = new NusaClient({
  rpcUrl: "http://127.0.0.1:8545",   // default
  expectedChainId: 1313376900,       // default mainnet; 1313376901 = testnet
});

console.log(await client.getChainId());                    // 1313376900
console.log(formatNusa(await client.getBalanceNative("nusa1..."))); // "1.5"

// Ed25519 (native v1): fetches sequence, verifies chain id, signs
// locally, submits via nusa_sendRawTx.
const keypair = keypairFromSeed(seed32Bytes); // your key, never hardcoded
const sent = await client.sendTransfer({
  keypair, to: "nusa1...", amountNative: parseNusa("0.25"),
}); // fee defaults to 1000 native base units
console.log(sent.hash);

// secp256k1 (v3 wallet-compat): EIP-1559 by default (type: 0 for
// legacy EIP-155), submitted via eth_sendRawTransaction. The charged
// fee is the fixed 1000 native base units; gas params only cover it.
const sentEth = await client.sendEthTransfer({
  privateKey: process.env.NUSA_SECP256K1_PRIVATE_KEY_HEX,
  to: "0x...", amountNative: parseNusa("1"),
});
console.log(sentEth.hash);
```

Transport failures report a safe origin (scheme and host) plus a known failure class, never endpoint credentials, path, query or fragment. The request URL itself remains unchanged; do not dump client configuration or treat arbitrary upstream JSON-RPC error messages as sanitized.

Signing helpers verify the node's chain id against `expectedChainId`
**before** signing and throw `ChainIdMismatchError` on mismatch —
nothing is signed or sent. Pass `expectedChainId: null` only if you
deliberately want to sign for whatever chain the node reports.

For local PQ-required native transfers, construct a client with
`requirePq: true` and a pinned `expectedChainId`. This explicit boolean
is fixed for that instance; it rejects classical/EVM signing helpers and
the known classical JSON-RPC submission methods before network activity,
including structured `nusa_sendTx`. The native raw submission method
checks the existing version-4 and pinned chain header; the node must
still decode and verify both signatures. Hybrid local signing uses
`sendHybridTransfer` and cannot override that configured chain. Read
methods remain available. This is a local guard against accidental
downgrade, not authentication of remote policy, full signature verification,
a security boundary against arbitrary code or other endpoints, or
end-to-end post-quantum readiness. Default remains false for compatibility.

Offline signing is also exported: `buildSignedTx` (Ed25519, from
wallet-app), `buildEthTransferTx` (secp256k1), `secp256k1Account`,
`keccak256`, plus address/unit helpers. Externally signed raw txs can be
submitted with `sendRawTx` (native) or `sendRawTransaction` (Ethereum
legacy/EIP-1559 transfer, e.g. from MetaMask).

## RPC coverage

Exactly the node's surface (`src/rpc/server.rs`); quantities are
returned as `BigInt`, chain id / net version as `Number`.

| Library | RPC |
|---|---|
| `getChainId`, `netVersion`, `clientVersion`, `netListening`, `syncing`, `accounts`, `blockNumber` | `eth_chainId`, `net_version`, `web3_clientVersion`, `net_listening`, `eth_syncing`, `eth_accounts`, `eth_blockNumber` |
| `gasPrice`, `maxPriorityFeePerGas` | `eth_gasPrice`, `eth_maxPriorityFeePerGas` (wei) |
| `getBalanceWei`, `getTransactionCount`, `estimateGas`, `getCode` | `eth_getBalance`, `eth_getTransactionCount`, `eth_estimateGas`, `eth_getCode` |
| `sendRawTransaction`, `getTransactionByHash`, `getTransactionReceipt`, `getBlockByNumber`, `getBlockByHash` | same-named `eth_*` |
| `ethCall`, `getStorageAt`, `createAccessList` | `eth_call`, `eth_getStorageAt`, `eth_createAccessList` — live EVM reads/tracing |
| `getBalanceNative`, `getSequence`, `getMempoolSize` | `nusa_getBalance`, `nusa_getSequence`, `nusa_getMempoolSize` |
| `sendRawTx`, `sendTx`, `getTx`, `getBlock`, `getLatestBlock`, `faucet` | `nusa_sendRawTx`, `nusa_sendTx`, `nusa_getTx`, `nusa_getBlock`, `nusa_getLatestBlock`, `nusa_faucet` |
| `call(method, params)` | raw JSON-RPC escape hatch |

Notes and honest limits:

- JSON-RPC errors throw `RpcError` with the node's `code`, `message`,
  `data`, plus `method` (and `httpStatus` for transport failures). Responses must be correlated to the exact submitted JSON-RPC id and version, with a 32 MiB streaming cap, identity encoding and no redirects. Custom fetch implementations must return a standard Fetch API Response with a readable body. This validates response shape, not remote node identity.
- `estimateGas` returns 21000 for a plain transfer and estimates
  contract calls/deployment via the EVM.
- Historical balances are not available on the node; `getBalanceWei`
  with an old block number surfaces that error. Unknown block tags are
  rejected client-side instead of silently meaning "latest".
- `sendTx` (`nusa_sendTx`) only works when the node runs a trusted RPC;
  otherwise the node replies "nusa_sendTx disabled; use
  nusa_sendRawTx". Prefer `sendTransfer` / `sendRawTx`.
- `faucet` is dev-only: the node must run with `FAUCET_ENABLED=true`
  (never on mainnet) and enforces its own cap/cooldown.
- `waitForReceipt(hash)` polls `eth_getTransactionReceipt`.

## secp256k1 signing, honestly

Node's `crypto` has secp256k1 ECDH and ECDSA, but it cannot sign a
Keccak-256 prehash: `crypto.sign(null, digest, ecKey)` silently hashes
the input with SHA-256 first (verified experimentally), which would
produce signatures the node rejects. So `buildEthTransferTx` does
ECDSA itself: RFC 6979 deterministic nonces (HMAC-SHA256 from
`node:crypto`), BigInt curve arithmetic, low-s normalisation, and a
pure-JS Keccak-256 (OpenSSL's `keccak-256` is not present on every
Node build). It is verified in `test.mjs` against the EIP-155 example
transaction byte-for-byte. Caveat: BigInt arithmetic is **not
constant-time** — same caveat as other pure-JS signers; only sign on a
machine you trust, and prefer a hardware/external wallet
(`sendRawTransaction` pass-through) for serious keys.

One node quirk is worked around: a signature whose `r` or `s` has a
leading zero byte is rejected by the node's decoder/reconstruction, so
the signer takes the next RFC 6979 candidate in that rare case instead
of emitting an unusable tx.

## Examples

```sh
node examples/chain-info.mjs
node examples/check-balance.mjs nusa1...        # or 0x...
NUSA_PRIVATE_KEY_SEED_HEX=<64 hex> node examples/send-transfer.mjs nusa1... 0.25
NUSA_SECP256K1_PRIVATE_KEY_HEX=<64 hex> node examples/send-transfer.mjs 0x... 1
```

Environment: `NUSA_RPC_URL` (default `http://127.0.0.1:8545`),
`NUSA_CHAIN_ID` (expected chain id). Keys come from the environment
only — never hardcode or commit a key.

## Tests

```sh
npm test   # node test.mjs — offline, mock JSON-RPC + one HTTP round-trip
```

Covers RPC encoding, error surfacing, balance scaling, Ed25519 and
secp256k1 signing determinism/addresses (incl. the EIP-155 vector), and
chain-id mismatch refusal on both signing paths.


### Optional local ML-DSA-44 v4 transfers (pre-mainnet)

With a Node 24+ build supporting native ML-DSA-44, the SDK can validate and
load the existing eight-field Rust `gen_nusa_tx` hybrid backup on Unix/WSL
(owner-only mode 0600/0400). It remains plaintext, is never rewritten, and
must not be exposed or sourced into a shell. This is a pre-mainnet test
capability, not production account migration or end-to-end quantum security.
The file loader fails if the provider is unavailable or metadata/keypairs
do not match.

```js
import { NusaClient, loadRustHybridBackup, TESTNET_CHAIN_ID } from "./index.mjs";
const hybrid = loadRustHybridBackup("/private/test-hybrid.env");
// Use only your controlled test RPC with the correct chain ID:
const client = new NusaClient({
  rpcUrl: "http://127.0.0.1:8545",
  expectedChainId: TESTNET_CHAIN_ID,
});
const result = await client.sendHybridTransfer({
  keypair: hybrid.keypair,
  pqSigner: hybrid.pqSigner,
  to: "nusa1...", // replace with your test recipient
  amountNative: "1000",
});
```

`sendHybridTransfer` explicitly checks the chain ID before signing,
obtains sequence for the hybrid address, and submits native wire v4 via
`nusa_sendRawTx`. It never falls back to v1. Caller-managed signers may
implement the existing `{scheme: "ml-dsa-44", publicKeyBytes, sign(bytes)}`
contract; the local loader verifies the keypair and uses the native crypto
provider. Restored hybrid keypairs are rejected by the classical signing
helper. The returned submission hash is not proof of finality.

Shared RPC JSON decoding refuses duplicate decoded member names, UTF-8 BOMs,
non-finite numbers and more than 128 nested containers. An ambiguous response
is not proof of a failed submission; reconcile the exact committed record.
