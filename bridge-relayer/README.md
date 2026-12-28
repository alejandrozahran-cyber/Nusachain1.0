# ZaraX Cross-Chain EVM Bridge Relayer Kit

Zero-dependency Node.js relayer service (supported runtime: 24.24.0 LTS or a
later 24.x security patch) for bridging verified canonical assets (`USDC`, `USDT`, `WETH`) from EVM chains to ZaraX.

## Architecture

1. Polls EVM blocks via `eth_blockNumber` + `eth_getLogs` (with `EVM_CONFIRMATIONS` safety lag). Live mode requires the exact configured deposit event topic. The relayer preflights all returned selected logs and blocks in the bounded scan window before any claim submission or cursor/nonce mutation. Malformed, removed, duplicate, out-of-range, wrong-topic, or mismatched-block logs stop the poll without advancing, so the operator can correct the RPC/ABI configuration and retry. This is consistency checking of committee-trusted RPC data, not receipt-proof verification.
2. Fetches every block's `stateRoot`/`receiptsRoot` via `eth_getBlockByNumber` and builds a continuous v2 `ExternalHeader` chain (`nusa-ext-header:v2`) from `checkpoint+1` to the event block (empty blocks carry the empty events root), signed by authorized committee Ed25519 keys. The Rust verifier requires this continuity and rejects proofs reaching more than 1024 blocks past the checkpoint — rotate the trusted checkpoint (validators + relayer env) before that; the relayer pauses with the candidate height/hash instead of skipping deposits.
3. Builds the SHA-256 Merkle inclusion proof over asset-bound `ExternalLockEvent` leaves (`nusa-ext-lock:v2`).
4. Signs both the bridge threshold claim (`nusa-bridge-claim:v3` (binds `from_address`; empty for mint/deposit), chain-qualified `claim_id = {externalChainId}:{txHash}:{logIndex}`) and the ZaraX RPC envelope (`x-nusa-*`), submitting to `POST /bridge/deposit`.
5. On the ZaraX side, `Withdraw` (`POST /bridge/withdraw`) is subject to `MAX_DAILY_BRIDGE_OUTFLOW` (default `1,000,000` whole tokens per asset per UTC day) and `MAX_CHECKPOINT_AGE_BLOCKS` (`1024`).

## Configuration

| Variable | Description | Default |
|---|---|---|
| `NUSA_REQUIRE_PQ` | Explicit local PQ-required policy: `true` refuses startup (even dry-run); malformed values refuse; absent or `false` retains existing classical configuration | *(unset)* |
| `DRY_RUN` | Logs deposits without broadcasting unless `"false"` | `true` |
| `EVM_RPC_URL` | EVM JSON-RPC endpoint (Sepolia/Mainnet/Anvil) | `http://127.0.0.1:8546` |
| `EVM_BRIDGE_CONTRACTS` | Comma-separated `<0xContract>=<SYMBOL>` pairs (e.g. `0x...=USDC,0x...=WETH`) | *(empty)* |
| `DEPOSIT_EVENT_TOPIC0` | Exact 32-byte EVM deposit event topic from the deployed ABI; required for live mode (recommended for dry-run too) | *(empty)* |
| `EVM_CONFIRMATIONS` | Finality lag in EVM blocks before relaying | `6` |
| `EVM_START_BLOCK` | Starting EVM block height | `1` |
| `BRIDGE_EXTERNAL_CHAIN_ID` | External chain id matching `BRIDGE_EXTERNAL_CHAIN_ID` on ZaraX node | `eth-sepolia` |
| `BRIDGE_EXTERNAL_CHECKPOINT_HASH` | Trusted checkpoint header hash (`0x...`) | *(sha256 genesis)* |
| `BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT` | Trusted checkpoint height; `EVM_START_BLOCK` must be height+1 on first run | `0` |
| `RELAYER_STATE_PATH` | Atomic restart state (next block, header cache, seen ids, nonce); dry-run never writes it | `relayer-state.json` |
| `RELAYER_FETCH_TIMEOUT_MS` | EVM/ZaraX fetch timeout (1000–60000) | `10000` |
| `RELAYER_SCAN_WINDOW` | Max blocks scanned per poll (1–1024) | `256` |
| `NUSA_RPC_URL` | ZaraX node RPC URL | `http://127.0.0.1:8545` |
| `NUSA_CHAIN_ID` | Target ZaraX ID | `1313376900` |
| `RPC_API_KEY` | Optional ZaraX node `x-api-key` | *(empty)* |
| `OPERATOR_SEED_HEX` | 32-byte Ed25519 seed of submitting operator (`OPERATOR_ADDRESSES`) | *(required)* |
| `COMMITTEE_SEEDS_HEX` | Comma-separated 32-byte Ed25519 seeds of the bridge committee (committee-attested bridge, not a trustless light client; seeds currently on one host) | *(required)* |
| `CLAIM_COSIGNER_SEEDS_HEX` | Optional comma-separated co-signer seeds (defaults to `COMMITTEE_SEEDS_HEX`) | *(committee)* |

### Post-quantum migration boundary

The existing relayer uses Ed25519 for the external header committee, bridge claim co-signers, and operator module envelope. With explicit `NUSA_REQUIRE_PQ=true` the CLI refuses before reading seed/state configuration or contacting RPC; dry-run also constructs classical signatures, so it is not exempt. This is a local startup guard, not a hybrid signing implementation, network policy, or authorization mechanism for imported library helpers. Unset or explicit false preserves existing classical behavior. Existing keys and state are not changed by the guard.

An actual migration needs separately reviewed, versioned header/claim/envelope formats, independently administered committee keys, compatible validator verification and activation/recovery tests; do not interpret this guard as completion or use it to alter the current checkpoint, quorum, or chain ID.

## Usage & Verification

Run unit tests (offline, zero dependencies):

```bash
node --test bridge-relayer/test.mjs
```

Dry-run against an EVM testnet RPC:

```bash
EVM_RPC_URL=https://sepolia.example.org \
EVM_BRIDGE_CONTRACTS=0xYourBridgeVault=USDC \
DEPOSIT_EVENT_TOPIC0=0xYourDepositEventTopic \
OPERATOR_SEED_HEX=... \
COMMITTEE_SEEDS_HEX=... \
node bridge-relayer/relayer.mjs
```

Set `DRY_RUN=false` only after validating checkpoint height/hash (`BRIDGE_EXTERNAL_*`) on the ZaraX validators. A normal deposit response must match the exact transaction, chain-qualified claim, event height, asset, amount and recipient. A duplicate transaction ID or exact claim replay error is only treated as complete after a matching completed transaction is read from the configured ZaraX RPC. Pending, malformed or mismatched responses do not mark the current event seen. This check trusts the configured RPC and is not a cryptographic proof or durable intent-reconciliation journal; uncertain results still require operator reconciliation before relying on the relayer in production. EVM JSON-RPC responses require a matching version and id, with a 32 MiB streaming response cap; ZaraX receipts and completion reads are capped at 64 KiB. Redirects and unsupported encodings are rejected.

Shared RPC JSON decoding refuses duplicate decoded member names, UTF-8 BOMs,
non-finite numbers and more than 128 nested containers. An ambiguous response
is not proof of a failed submission; reconcile the exact committed record.

### Local relayer state file safety

Keep the existing state in a trusted, private directory with a single writer.
The v1 format, header checkpoint and event/nonce semantics are unchanged.
Inputs must be bounded regular UTF-8 files (4 MiB), not symbolic links or
special files; symlink and inconsistent/oversized files fail closed, rather
than silently restarting. Fresh output is committed with exclusive same-volume
hard-link creation; updates use a private temporary file, flush and atomic
rename after checking that the existing file still matches. Directory fsync
remains best-effort. This is not a filesystem sandbox against a hostile local
owner, concurrent-process lock, durable intent journal, proof of completeness
or replay-policy change. Preserve existing state and verify recovery before
considering an operator-directed reset.
