# ZaraX performance and security roadmap

**Scope: pre-mainnet.** Throughput means successfully finalized application
transactions, not submissions, consensus votes, simulation calls or theoretical
peak. Do not advertise a single-host measurement as a geographically distributed
mainnet result.

## Existing protocol envelope

The BFT path enforces at most 2,500 native transactions, at most 2,500 module
operations and a 4 MiB encoded block body. Production-like networks are clamped
to the canonical minimum 12-second block interval. Consequently the count-only
native upper bound is 2,500 / 12 ≈ 208.3 finalized TPS, before the byte cap,
quorum, replication, CPU, I/O, and view changes. Larger hybrid ML-DSA-44
transactions can hit the byte cap earlier. Do not add native and module counts
or L2 execution rates to a native TPS headline.

This phase optimizes within those limits. It intentionally does not shorten
block time, change emission, increase wire limits, alter chain IDs, reduce quorum,
skip validation, enable unreviewed speculative executors, or remove old keys.
Solana-class throughput would need a separately reviewed network/consensus,
execution, storage and data-availability architecture, not merely a higher
configuration value. 100, 500 and 1,000 TPS are milestone aspirations, not claims;
the latter two cannot be reached as native L1 capacity within the current envelope.

## Measurement

Run reproducible strict benchmarks in fresh local scratch PostgreSQL, with test
keys and no live RPC credentials. On a dedicated non-root developer machine with
PostgreSQL binaries and compiled release helpers:

```sh
TPS_SENDER_POOL=800 python3 scripts/audit_local.py --pg-bin /path/to/postgres/bin \
  --profile release --stage tps --count 2400 --label baseline --out baseline.json
TPS_SENDER_POOL=200 python3 scripts/audit_local.py --pg-bin /path/to/postgres/bin \
  --profile release --stage tps --native-signature hybrid --count 600 \
  --label hybrid --out hybrid.json
```

The paired performance CI compares exact PR base and candidate binaries on the
same runner with the same harness, sender pool, concurrency, 12-second interval,
fresh distinct scratch databases and release profile. Ed25519 and hybrid
Ed25519+ML-DSA-44 native transactions are separate workloads. Only transaction
signature type changes; validator consensus signatures are not implied to be PQ.
A higher-load candidate-only run probes 1,600 senders and 4,800 native
transactions per topology. Each scenario must finalize every unique receipt on
all nodes and converge with correct balances; no weakened correctness gates.
First-attempt failures, all RPC retries, RPC latency and wave timings are
reported separately. Ordered balance crossings are only an approximate
finalization-latency distribution; sample coverage is reported. Client key
generation, signing and exhaustive receipt checking are outside the timed window,
not admission, gossip, validation, execution, persistence and convergence.

Microbenchmarks measure components, not chain throughput. Use repeat trials
and report median/range, hardware, host load, topology, byte sizes, transaction
types, block count, p95/p99 application latency, reject/retry counts and finality.
Compare sustained workloads rather than a 200-transfer single block.

## Gates beyond this implementation phase

- **L1:** demonstrate deterministic execution under independent validators;
  benchmark hybrid signatures, skewed/hot accounts, storage I/O and memory,
  validator failures, packet loss, view change, catch-up and restart. Preserve
  the exact committed-state, replay, balance and consensus invariants. A
  conflict-aware executor needs verified differential state/receipt tests before
  replacing the default path. A protocol upgrade for higher capacity requires
  a reviewed proposal, migration/rollback and adjusted issuance policy if the
  finality interval changes.
- **L2:** continue optimizing bounded execution/batching; design an independent
  availability layer, authenticated snapshot/predecessor and data retention,
  independent proof replay, reliable sequencer/withdrawal/exit safety and
  adversarial tests before public assets. A fast local Wasmtime example is
  not proof of decentralized rollup capacity. No unsupported availability claims.
- **L3:** watchdog must report limited coverage, stale data and failures; a
  notification or heuristic is not evidence of fraud. L1 decides challenges
  with deterministic replay; no unilateral AI control over funds or privileged
  operator key in a public service. Add independent WASM replay and paging /
  verifiable data availability before claiming full coverage.
- **Network launch:** establish at least four separate test-only validator
  hosts/operators, with agreed signed genesis, verified sentry DNS/IP, test keys,
  least-privilege RPC/firewall and backups. Run repeat baseline/candidate load
  across the same hosts and network conditions for 24h or longer, including
  validator outage/restart, isolation and recovery drills; confirm receipts and
  quorum after every failure. No real assets and no public testnet claims until
  these actual gates pass. Never alter production DNS or use a production key
  for a load test. Independent security review and remediation are release gates.

The shared-host harness does not provision servers, activate DNS, test external
bridge payouts, enable production proof-of-human enrollment or launch mainnet.
