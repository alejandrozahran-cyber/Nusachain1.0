# ZaraX maturity phase 3 (pre-mainnet)

This phase adds an offline retained-page collector for optimistic L2 replay,
an explicit fail-closed L3 configuration guard, and a sampled full-duration
independent-testnet mesh probe. It does not activate a network or certify
mainnet readiness. The Rust execution/consensus source and dependencies are
unchanged from the reviewed phase 2 base.

## Throughput experiment: deferred

A candidate optimization avoided deep-copying borrowed transactions in the
sequential executor. Exact receipts, roots and state matched the owned path
in all eight executor modes. Local functional tests passed, including the
actual four-validator synthetic financial flow. However, the high-load
paired runs did not establish a dependable throughput improvement:

| Run order | Validators | Base TPS | Experimental TPS |
|---|---:|---:|---:|
| Base then experiment | 3 | 43.77 | 43.45 |
| Base then experiment | 4 | 40.82 | 33.80 |
| Experiment then base | 3 | 32.16 | 49.53 |
| Experiment then base | 4 | 36.58 | 33.92 |

Each run finalized 4,800 unique native transfers per topology (1,600
senders, concurrency 100, same shared machine, same harness, fresh scratch
PostgreSQL clusters), with exact receipt verification, converged state and
correct accounting; no failed receipts, rejects, unresolved transfers or
admission retries. Shared-host observations vary substantially, and the
four-validator experimental results were lower in both orders. They do not
establish a causal regression or a sustainable TPS estimate.

The experiment is **not included** in this release candidate. Continue
measuring speculative execution, execution-guard waits, state-root and
transaction/persistence costs; retain the current validation, quorum,
12-second block interval, transaction/byte limits and tokenomics. Test
repeat workloads on separately administered hosts before capacity claims.

## Scope and limits

- Offline collected pages can be turned into the exact worker request
  only after bounded local consistency checks. Missing, stale or malformed
  captures fail closed. The result is not authenticated data availability,
  a certified checkpoint, or an authorized challenge.
- L3's classical signer refuses incompatible PQ/hybrid configuration instead
  of silently downgrading. The explicit ML-DSA-44 local SDK/CLI path remains;
  L3, KMS, browser, validator and bridge end-to-end migration is unfinished.
- A read-only mesh observation can now require the full specified duration
  and a new shared finalized height within a maximum progress gap.
  RPC samples are not independent ownership/certificate proof and no
  multi-host 24-hour soak has been performed here.
- Real-asset operation still requires authenticated history/availability,
  safe exits, independent validation and external security review, verified
  financial risk controls, deployment and backup/restore drills, independent
  operators and remediation. A passing internal test is not certification.
