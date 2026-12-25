# Batch 76 — EIP-2930 access lists + stake delegation (23 Dec 2026)

Founder approval: 23 Dec 2026 03:56 WIB ("Gas lanjut ajaaaaa")
after the batch-76 scope explanation. Head before: `fcd0df1`
(batch 75, Zarax rebrand). Chain IDs, cap/allocation
(19M = dev 2M + Founder 1M + public 16M), BFT-only,
reward 5, halving 1.6M blocks, 12s block time, dynamic UBI
equal split: all unchanged. Domain/repo rename, anti-spam
fee, QRIS/payments, VPS/public testnet: untouched, as
instructed.

## 1. EIP-2930 access lists (done, wired + tested)

- Tx type 1 (EIP-2930) is now accepted end-to-end:
  `eth_sendRawTransaction` RLP decoding
  (`[chainId, nonce, gasPrice, gasLimit, to, value, data,
  accessList, yParity, r, s]`), signature recovery, hash =
  keccak256 of the canonical signed payload (byte-identical
  reconstruction required, as before).
- Type 2 (EIP-1559) access lists are no longer rejected;
  they parse and execute with the same semantics.
- The access list is a first-class tx field
  (`eth_access_list`), bound into the Ethereum signing
  payload and into the native gossip encoding (appended
  after `eth_data`; pre-batch-76 encodings without it decode
  identically). Tampering with the list breaks signature
  recovery (tested).
- Intrinsic gas includes EIP-2930 charges: 2400/address +
  1900/storage key, on top of 21000 + 4/16 calldata +
  creation costs. A gas limit below intrinsic (including
  access-list charges) is rejected before admission, for
  every v3 tx type.
- Execution pre-warms listed addresses and storage slots
  (EIP-2929 warm prices on first access). Tested with exact
  gas numbers: SLOAD cold 2100 vs pre-warmed 100; SSTORE
  fresh slot 20000+2100 cold vs 20000 pre-warmed; intrinsic
  formula exact for call and create.
- Malformed access lists fail closed: wrong entry arity,
  address != 20 bytes, storage key != 32 bytes, non-list
  entry/list, caps exceeded (1024 addresses / 8192 storage
  keys). Legacy txs carrying an access list are invalid.
- `eth_call` / `eth_estimateGas` accept `accessList` in the
  call object and simulate with the same intrinsic/pre-warm
  semantics, so estimates match execution. Pending-tx RPC
  rendering reports the real access list.
- `eth_createAccessList` tracing is still not implemented;
  it returns an honest error saying so (access lists are
  accepted in transactions and call/estimate simulation).
- Coordinated upgrade: `EVM_SCHEME` bumped to `evm-v4:...`
  (bound into the consensus `config_hash`), so a pre-batch-76
  node is rejected at handshake instead of diverging on
  type-1/access-list transactions. Safe while the public
  testnet is OFF; all validators must upgrade together.

## 2. Per-account module-state rows (safe part done; format change deferred, honestly)

- Not done as a storage-format change in this batch. EVM
  accounts are already parsed/mutated per-account inside the
  stored JSON value (batch 74, root format unchanged), and
  the remaining O(state) terms are the generic module-state
  layer's (whole-value clone/canonicalisation per save).
  Moving every module to per-account rows changes the Merkle
  leaf set and state-root format across mem/KV/Postgres,
  snapshot/restore and state-sync — a coordinated upgrade
  that deserves its own batch with migration tests, not a
  rider on this one.
- What is wired now: `MODULE_STATE_FORMAT`
  (`module-state-v1:json-blob-per-module`) is bound into the
  consensus `config_hash`. When the per-account-rows upgrade
  is taken, bumping this constant makes old nodes fail the
  handshake instead of diverging silently — the exact
  mechanism the upgrade needs.
- Deterministic-root evidence already in tree and still
  green: two independent states executing the same EVM txs
  produce identical `module_state_hash`
  (`batch73_two_validators_same_state_hash`); snapshot/
  restore rollback tests remain fail-closed.

## 3. KZG / BLS12-381 (unchanged, fail-closed)

- Provenance of a trusted setup still cannot be verified
  from a trusted source in this environment, so no
  constants were vendored. Precompile 0x0a (KZG point
  evaluation) and 0x0b..=0x11 (BLS12-381) keep failing the
  call honestly with documented errors; this is part of the
  `evm-v4` scheme string bound into `config_hash`.

## 4. Stake delegation (done, wired + tested)

- New signed module ops, replicated like `validator/stake`:
  `POST /validator/delegate` and `POST /validator/undelegate`
  with body `{"validator", "delegator", "amount"}`; the
  delegator must sign (auth actor binding added).
- Delegated funds enter the validator's locked stake (epoch
  weight and slash collateral include them); ownership is
  tracked in replicated delegation records
  (`validator-delegations-v1` module state, bound into
  `module_state_hash`/Merkle root, snapshot/restore with the
  rest of state). Self-delegation and delegation to a
  suspended/unknown validator are rejected.
- Rewards: the proposer's block credit (98% reward share +
  fee share) is split pro-rata by active delegated stake
  over total locked stake; the proposer keeps the remainder
  (own share + rounding dust), so the split sums exactly and
  supply accounting is unchanged. No commission (a commission
  rate would be a Founder/economics decision).
- Undelegate moves the amount to an unbonding record,
  credited back to the delegator after `UNBONDING_BLOCKS`
  via the same per-block `process_unbonding` path; locked
  while the validator is suspended, same as unstake.
- Slashing: active delegation records share the delegated
  portion of the actual stake cut pro-rata (exact total,
  dust to the largest record — no double-count, invariant
  `delegated_active <= locked_stake` preserved); unbonding
  records are cut by the slash percent with the cut credited
  to `system:treasury`. Both equivocation and oracle slash
  paths hook this.
- The validator may only unstake its own remainder
  (total − delegated); unstaking delegator funds is rejected.
- `DELEGATION_SCHEME` is bound into `config_hash`; pre-76
  peers are rejected at handshake.
- Tested end-to-end in-memory: delegate 6000 on own stake
  4000 → 60/40 reward split of the 4.9 ZRAX validator credit
  exact; undelegate/unbonding release timing; 50% slash
  halves stake and active delegation exactly; suspended
  locks; supply invariant accounts + locked stake ==
  initial + minted.

## 5. Explorer / wallet end-to-end (self-tests green)

- web-wallet: 21/21 tests pass (chainName Zarax Mainnet/
  Testnet, nativeCurrency ZRAX, 18 decimals).
- explorer-frontend: 12/12 pass. web3-client: 10/10 groups
  pass. wallet-app: self-test all assertions pass.
- RPC surface exercised by the Rust test suite: eth_call,
  eth_estimateGas, receipts/logs, access-list call objects
  (batch 76), chain id/name/currency unchanged.
- Not claimed: a live browser session against a running
  node was not part of this batch; the above are the
  packages' own self-tests plus RPC-level Rust tests.

## 6. TPS re-measure

- Finalized TPS re-measured with the existing harness
  (`scripts/benchmark_tps.py --skip-build --topologies 3val
  --kinds native,module --concurrencies 200`, release build,
  3 BFT validators, separate Postgres DBs, canonical 12s
  block time; harness boot fixed to set the sandbox upgrade
  admin pubkey the production-mode guard now requires):
  - native: 200 submitted / 200 finalized / 0 rejected,
    1 block, elapsed 12.55s, **15.93 finalized TPS**,
    converged on all nodes, accounting exact.
  - module: 200 submitted / 88 finalized / 112 admission-
    rejected, 2 blocks, elapsed 22.75s, 3.87 finalized TPS,
    converged, accounting exact.
  The native burst fits in a single block, so elapsed time
  is dominated by the 12s block interval: this measures
  burst finalization at canonical block time, not sustained
  throughput capacity. It does not reproduce the historical
  ~149 TPS figure (different, unrecorded harness conditions),
  so ~149 must not be quoted as the current measured number
  without re-measuring under stated conditions. In-process
  bench numbers are not finalized TPS. No 50K claim.

## Tests

- Workspace: 862 passed / 0 failed / 15 ignored
  (`cargo test --workspace`). New batch-76 tests:
  `batch76_eip2930_and_1559_access_list_round_trip`,
  `batch76_access_list_intrinsic_and_prewarm`,
  `batch76_delegation_reward_unbonding_slash`, plus the
  malformed-access-list cases in
  `precision_and_unsupported_rejections`.
- One pre-existing parallel-run flake observed once
  (`with_block_tx_raii_guards_cleanup_on_panic_and_abort`
  failed in a parallel run, passes standalone and in the
  final full run) — recorded here, not hidden.

## Still waiting on Founder decisions (unchanged)

Multisig signer addresses + threshold (dev/Founder buckets),
UBI verification provider, bridge withdraw policy, GameFi
rules, public testnet, external audit, domain purchase,
GitHub repo rename, trademark. Per-account module-state rows
(item 2) are the next coordinated-upgrade candidate.
