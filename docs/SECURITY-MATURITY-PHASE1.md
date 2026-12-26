# ZaraX security maturity — phase 1 (pre-mainnet)

This candidate is an internal hardening increment, not an external audit or a
mainnet release. Review it on a fresh disposable chain; never apply changes
in-place to a live network holding value. The protocol identifiers and token
emission remain unchanged. Account-boundary validation, risk arithmetic,
receipt reporting and rollback checks can change outcomes for historically
invalid or edge-case requests; mixed-version replay is not assumed safe.
Any deployment to an existing chain requires a reviewed coordinated activation,
compatible historical replay/rollback evidence, and a backed-up state.

## Implemented in this phase (verification gates required)

- L2: serialize all service mutations across asynchronous escrow transfers,
  precompute checked balances/counters/coverage and deterministic debits
  before transfer, and stage fraud rollback accounting before updating batch
  status. Preserve challenge/finality rules and the L1 adjudicator. No forced
  exit, new proof format or claimed trustless data availability.
- L3: separate global live watchdog coverage from dry-run and targeted scans;
  reject malformed/incomplete retained history; report staleness honestly.
  Reserve exact challenge operation IDs before submission in private durable
  storage; reconcile finalized receipts and actual batch status without
  re-signing an unknown outcome. Restrict the default compose watchdog RPC
  credential to its signed fraud route and designated reads. Deployment of
  live watchdog remains explicitly gated. A bounded worker protocol draft is
  **not** a running independent WASM verifier.
- PQ: exclusive private key exports and complete hybrid recovery metadata,
  genuine cryptographic preflight, separate classical consensus identity and
  hybrid receiving account, trusted structured v4 compatibility. Do not turn
  on a global require-PQ switch, remove old files, or label the consensus as
  post-quantum until an explicitly reviewed activation is implemented.
- DeFi: separate public token transfers from protocol custody boundaries;
  exact bounded DEX quote/impact arithmetic; exact risk health ratios for
  small base-unit debts, checked registered decimals in lending risk paths,
  projected stablecoin collateral health, reject self-backed collateral.
  Liquidation settlement below the current precision is expressly blocked
  rather than treating a positive debt as zero. Repayment remains available.

## Priorities for subsequent increments

1. **Authenticated L2 replay data and exit liveness.** Provide bounded,
   paginated read-only audit data with explicit retained/pruned coverage,
   stable snapshots and versioned rules before independently verifying
   commitments. A paged RPC snapshot is not a cryptographic availability
   proof. A later format/activation proposal must bind complete ordered
   inputs, prestate and runtime version to certified L1 commitments; cover
   retention, pruning, archive recovery, and independently hosted replay.
   Forced inclusion/escape and finalized per-account exits require a reviewed
   protocol design, not weakening the current exit guard.
2. **Independent L3 WASM replay and operational recovery.** Use a pinned
   shared deterministic execution worker with bounded time/fuel/memory and
   no untrusted reported outputs as execution inputs. Unavailable/unsupported
   worker is a coverage limitation, not proof of fraud. Separate deterministic
   invalidity from local infrastructure failure before any live automated
   adjudication claim. Complete authorized activation, nonce/receipt journal
   recovery rehearsals, and monitor challenge windows without claiming
   finalized success before committed state.
3. **PQ end-to-end.** Browser local cryptography and hybrid signing, SDK/L3/KMS
   interoperability, encrypted recovery and key rotation, reviewed versioned
   validator registry and consensus/P2P/certificate/evidence/bridge/admin
   migration. Preserve historical signatures and key files; agree a migration
   and rollback policy first, never force a classical/hybrid downgrade.
4. **Financial risk model.** Verified collateral listing and asset/oracle
   identity, durable typed oracle observations without counting a pending
   observation as an accepted price; independent adjudication before any
   irreversible penalty. Exact liquidation settlement across decimals,
   normalized share/interest accounting and impaired-pool liquidity/exit
   policy, funding coverage, caps and conservative stress scenarios. Reconcile
   historical balances/snapshots before activation. No real funds or external
   market data used by internal tests.
5. **Release gates.** Warmup/restart, adversarial receipts and state hashes,
   independently hosted validators, real recovery/soak and incident drills,
   key custody, reproducible builds, independent security review and remediation.
   Default-deny public routes; only marked independently verified modules
   should be enabled for real value.

The safer release target is a narrow, proven core and separately gated
experimental modules. A high test count or faster isolated operation is not a
certification of the full chain.
