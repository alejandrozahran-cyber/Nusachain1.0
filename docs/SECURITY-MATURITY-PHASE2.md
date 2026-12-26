# ZaraX security maturity — phase 2 (pre-mainnet)

This is an internal engineering increment. It is not an external audit,
production launch or proof of independent network operation. Use only a
fresh test-only chain and verified local helpers. Preserve the chain's
existing wire formats, tokenomics, block interval, limits and quorum.

## Evidence and intended scope

- **L1 private measurement:** optional bounded stage timings in a disposable
  loopback dev node, including incoming proposal validation, guard wait,
  speculative execution and final application. No protocol rule, authority,
  production endpoint or parameter changes. Timing counters include attempts
  and nested work; they are not by themselves application finality or TPS.
- **L2 retained replay inputs:** paged operator-only manifest, ordered raw
  inputs and prestate; explicit pruned/reverted/unsupported/stale coverage;
  bounded page size, query, concurrent responses and scan effort. Node-local
  consistency is not cryptographic authentication or availability.
- **L3 local offline replay:** shared L1/L2 transaction transition and actual
  Rust Wasmtime worker; strict canonical request validation, independently
  pinned fingerprint/binary, bounded worker resources and local differential
  fixture. Worker does not sign, fetch public data or autonomously challenge;
  errors remain availability limitations. Existing L1 challenge rules stay
  unchanged. No live integration with the watchdog yet.
- **PQ client interoperability:** explicit local hybrid recovery/signing path
  only; keep old key material and classical-consensus identity distinct.
  Do not advertise a fully migrated validator/P2P/bridge or browser wallet.

## Benchmark interpretation

PR20 same-machine sequential 1,600-sender, 4,800-transfer workloads on a
private disposable PostgreSQL cluster finalized every unique receipt on all
nodes. PR19 baseline to PR20 candidate: 35.71→43.97 TPS (3 validators) and
31.60→38.81 TPS (4 validators). Average 960 transactions per finalized block;
mean elapsed per finalized block 26.88→21.83 and 30.38→24.74 seconds, with
approximate p95 confirmation 48.63→36.44 and 61.79→47.69 seconds. Finite shared
host evidence, not a persistent throughput claim. Round-change observations
highlight a candidate bottleneck; private stage timings are needed to test
which costs dominate. Do not shorten consensus timeout/block interval or
reduce quorum to chase TPS. Repeat uninstrumented paired trials for honest
throughput comparisons and test separate hosts before launch.

## Remaining mainnet gates

- Authenticated complete ordered execution inputs and prestate tied to
  certified L1 commitments; retention/independent data availability and
  archive recovery; versioned canonical commitments and runtime activation;
  independent multi-host replay, operational challenge and exit liveness.
- End-to-end PQ migration for actual user clients, validator/P2P/certificates,
  admin and bridge; independently reviewed versioned activation, recovery,
  mixed-version/rollback behavior and no premature old-key deletion.
- Financial collateral/oracle policy, exact liquidation and impaired-pool
  settlement/share accounting, lifecycle and conservation invariant tests.
  Do not enable real-asset modules until their specific risk gates are met.
- Independently administered validator hosts, reproducible deployment and
  evidence, backup/restore and prolonged soak, independent security audit
  and remediation. A high internal test count does not substitute for these.
