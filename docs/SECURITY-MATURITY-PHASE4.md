# ZaraX maturity phase 4 (pre-mainnet)

This phase keeps the consensus, Rust execution, persistence and financial
settlement source unchanged from the phase 3 base. It adds narrowly
bounded offline L2 Merkle inclusion verification at an independently
supplied checkpoint, an offline PQ provider fixture, and stricter typed
oracle checks of the synthetic test-only financial flow. These are
verification improvements, not a certificate, live PQ signer, production
oracle certification, or mainnet activation.

## Local diagnostic experiment (not included)

A separate private, dev-only diagnostic experiment sampled aggregate
execution stages on a shared host with 4,800 native transfers per topology,
1,600 senders, and three/four scratch validators. It finalized all unique
receipts, with verified state/accounting and zero rejection, unresolved,
failed-receipt or admission-retry counts. Observed 44.90 / 36.87 TPS are
instrumented finite-workload measurements, not paired gains or production
capacity. The diagnostic code is not included here.

| Aggregate observed stage | 3-validator mean (ms) | 4-validator mean (ms) |
|---|---:|---:|
| Native transaction batch | 1522.87 | 1881.48 |
| Incoming speculative guard wait | 691.69 | 920.23 |
| Incoming speculative execution | 1689.99 | 2058.17 |
| Final application execution guard wait | 954.15 | 1319.18 |
| State root calculation | 6.29 | 7.21 |
| Block economics | 23.65 | 25.11 |
| Block commit | 0.29 | 0.89 |

These are cumulative attempt timings, including warmup and potentially
cancelled/rejected work. Nested intervals overlap and are not additive;
means are not latency quantiles and cannot establish causality. The
sample suggests prioritizing the native execution path, rather than
changing hashing algorithms or reducing the consensus quorum. Further
narrowly reviewed experiments and independent host testing are required.
No consensus-affecting diagnostic or optimization code is being shipped
in this phase.

The independently verified certificate/validator-history checkpoint,
large retained proofs and data availability, exit liveness, production
PQ migration, economic risk controls, independent validators, backup
and restore tests, independent audit and remediation remain release gates.
