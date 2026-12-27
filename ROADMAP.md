# ZaraX — status & roadmap

Honest current state as of 25 Dec 2026 (batch 85). No launch
dates are set; anything with a date in `docs/archive/` is history,
not a plan.

## Where the project is

- **Pre-mainnet.** Public testnet OFF, public RPC not live, no
  independent validator set, no external security audit, no
  market/listing/price. The shipped compose stack is single-node;
  seeds/validators are operator-supplied and none are live yet.
- **Consensus:** Tendermint-style BFT (locking, stake-weighted
  quorum, equivocation slashing, Top-50 rotation, liveness
  auto-jail). BFT-only emission; PoW miner disabled fail-closed.
- **Execution:** multi-VM — EVM wired to replicated state
  (deploy/call, CREATE/CALL, precompiles incl. BN254 pairing;
  KZG/BLS12-381 fail closed) plus WASM contracts and a Wasmtime
  rollup VM with optimistic fraud proofs.
- **State:** Merkle-committed, per-entity module-state rows
  (EVM accounts/receipts and all replicated non-EVM modules),
  embedded KV (redb) default for new nodes, Postgres supported.
- **Tokenomics locked:** cap 19,000,000 ZRAX = dev 2M + Founder
  1M + community airdrop 2M + public emission 14M (reward 5,
  halving 1,400,000 blocks, 12s). See `TOKENOMICS.md`.
- **Measured finalized TPS** (3 validators): batch 80 one-wave
  200 tx/block = 15.73, 400 = 24.84, 600 = 34.48; batch 85
  sustained 800/block x 3 blocks = 2,400/2,400 finalized,
  55.65 TPS, converged. Above 800/block: unmeasured.
- **Frontends:** ZaraX Scan explorer (indexer-backed), web
  wallet, CLI wallet, airdrop campaign pages that state plainly
  that eligibility is undecided. Nothing is publicly deployed.

## Publication gates

| Gate | State |
| --- | --- |
| 1. 10 validators, identical state roots | Proven **in-process only** |
| 2. Safety with offline/equivocating validators | Proven **in-process only** |
| 3. Fraud proof cannot revert a valid tx | Proven (adversarial tests) |
| 4. Single supply invariant on every mint path | Proven |
| Stable public testnet with independent validators | **Not started** (testnet OFF) |
| External security audit | **Not done** (internal only, `AUDIT.md`) |

Mainnet only after all gates, a stable public testnet, an
external audit and independent validators.

## Known technical gaps

Pre-testnet replay-state cutover and test status: [hardening 02](docs/pre-testnet-hardening-02.md).

- External reads can observe uncommitted speculative state while
  an ambient block transaction is open (batch 80 finding); read
  isolation is not fixed yet.
- Experimental zkVM STARK proves bounded custom arithmetic; the ZK
  rollup statement does not prove the full WASM state transition and
  is gated off by default. See [ZK maturity boundary](docs/ZKVM-MATURITY.md).
- KZG (`0x0a`) and BLS12-381 (`0x0b..=0x11`) precompiles fail
  closed — recognised, not implemented.
- Bridge is committee-attested and one-way (EVM→ZaraX); no
  trustless light client, no withdraw relayer/Solidity vault.
- ML-DSA-44 PQ covers hybrid tx v4 + signed module requests
  only, off by default; not end-to-end quantum resistance.
- Live Docker build/up on a deployment host and sustained
  multi-block capacity above 600 tx/block are unverified.
- `wasm-storage` remains a local-only blob by design (excluded
  from the state hash); all replicated modules are per-row.

## Open Founder decisions (not decided in code)

- Airdrop eligibility criteria, snapshot and per-person amounts
  (then an eligibility backend can be built honestly).
- Multisig signer addresses + thresholds for dev/Founder/
  community buckets; Founder payout address.
- Genesis liquidity reserve vs waiting for the vesting cliff
  before any day-one pool (changes the allocation split).
- UBI human-verification provider (operator-manual today).
- Delegation commission rate, bridge withdraw path, GameFi
  reward rules, fungible mint/burn authority.
- Approved logo/branding asset, domain purchase, GitHub repo
  rename, trademark check.
- Public testnet launch and external audit engagement.

Rejected, do not build: QRIS/payments, dynamic anti-spam fee.
