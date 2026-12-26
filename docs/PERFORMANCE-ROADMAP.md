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

## Private consensus phase diagnostics (opt-in local audit)

To distinguish proposal construction, signature checks, speculative execution,
execution-guard waits, apply serialization, transaction execution/storage, and
local finalization attempts, use the **instrumented** release binaries with:

```sh
TPS_SENDER_POOL=1600 python3 scripts/audit_local.py --pg-bin /path/to/postgres/bin \
  --profile release --stage tps --count 4800 --consensus-timings \
  --label profile-local --out profile-local.json
```

The flag is accepted only for the dedicated local multi-validator audit. It is
not enabled in ordinary CI, and must not be enabled on a deployed node. The node
requires the explicit opt-in, exact `dev` network and `NUSA_PRODUCTION=false`,
plus numeric loopback RPC and P2P listeners. No metrics endpoint, wire change,
protocol configuration, guard change or altered validation path is introduced.
The reporter is a separate thread; consensus work does not wait for diagnostic
I/O. Counter contention skips the observation and increments `missed` rather
than waiting. Only 14 fixed stage counters (`attempts,sum_us,max_us`) plus missed
count are reported, at most one small snapshot every five seconds and at most
720 opportunities per process. Logs contain no transaction contents, keys,
addresses or labels derived from network messages in this format.

The optional JSON `local_consensus_timings` contains only the most recent valid
numeric snapshot in a bounded tail of each scratch node log, or `null` if none
is available. Snapshots are cumulative process observations, **include warmup**,
and may omit final work (periodic reporting ends with the process or after one
hour). They include rejected, duplicate and cancelled attempts where a timer was
started; neither the attempts nor their sums represent successful transactions.
Nested phases overlap and do not sum to wall time. No p95 is inferred from sum or
max. `local_finalize_apply` times only locally initiated application attempts;
`apply_total` includes sync and local apply attempts. `fresh_proposal_total`
excludes re-proposals of locked payloads. `apply_txn` includes the transaction
wrapper and its execution/storage/commit or rollback; it is not a DB-only metric.

Use this alongside (not in place of) strict receipt/convergence checks and the
existing per-workload finalized TPS, block interval, approximate confirmation
latencies and RPC telemetry. Missing or incomplete timing data is not a passing
profiling result, though it cannot change correctness-gate interpretation.
Repeat uninstrumented workloads for comparable throughput because diagnostics
add some overhead. Do not publish the private scratch log or infer a causal
bottleneck/production TPS from a single shared-host run.
