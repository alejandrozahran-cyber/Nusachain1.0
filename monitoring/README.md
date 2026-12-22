# Monitoring — Prometheus + Grafana (real metrics only)

This directory is the observability config home for the compose stack.
It contains configuration only — no code. The legacy Go/Python
monitoring modules that used to live here (archive removed in batch 5; history in git)
were deleted on revival: they were never wired into any service, parts
did not compile, and their economics/security/TPS figures were invented
constants, not measurements. History remains in git.

## How it works

```
nusa-node:8545/metrics ──scrape 15s──▶ prometheus:9090 ──query──▶ grafana:3000
        (GET /metrics)                  (this config)            (provisioned)
```

- The node serves `GET /metrics` (`src/rpc/server.rs`) in Prometheus
  text format: the two node series below, read live from
  `WorldState`. In the default compose stack `GO_EVENT_URL` points
  at the Go sidecar, so the response additionally appends the
  sidecar's own `/metrics` body when it answers (batch 62 doc fix;
  with `GO_EVENT_URL=off` it is exactly the two node series). The
  dashboard deliberately panels only the node series.
- Prometheus scrapes it using `prometheus/prometheus.yml` (job
  `nusa-node`, target `nusa-node:8545`, path `/metrics`, every 15s) and
  also scrapes itself (job `prometheus`).
- Grafana is provisioned from `grafana/provisioning/`: the Prometheus
  datasource (`datasources/prometheus.yml`, default, pointing at
  `http://prometheus:9090` on the compose network) and the **Zarax Node**
  dashboard (`dashboards/nusa-node.json`, loaded via
  `dashboards/dashboard.yml`). Edit these files in git; UI edits to the
  provisioned dashboard/datasource are disabled so config stays the
  source of truth.

## Run

Monitoring comes up with the rest of the stack — no extra steps beyond
the normal `.env` (Grafana admin credentials come from
`GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD`):

```bash
docker compose up -d
```

| Service | Binding | Notes |
| --- | --- | --- |
| `prometheus` | `127.0.0.1:9090` | TSDB in the `prometheus_data` volume, 15-day retention |
| `grafana` | `127.0.0.1:3001` | Login `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD` from `.env` |

Both bind to localhost only. Prometheus has no auth of its own — do not
republish port 9090 on a public interface without putting auth/TLS in
front of it. The node's `/metrics` is likewise unauthenticated; it is
reachable only inside the compose network and via the node's existing
localhost-bound 8545 port.

Quick check once the stack is up:

```bash
curl -s http://127.0.0.1:8545/metrics
curl -s 'http://127.0.0.1:9090/api/v1/query?query=up'
```

## What is measured

| Series | Type | Meaning |
| --- | --- | --- |
| `nusa_block_height` | gauge | Current block height from `WorldState` |
| `nusa_tx_total` | counter | Cumulative transactions processed |
| `up{job="nusa-node"}` | gauge | 1 while Prometheus scrapes succeed, 0 when they fail |

The dashboard's tx/s panels show `rate(nusa_tx_total[5m])` — the
**observed** transaction rate over the last 5 minutes. That is actual
load, not maximum throughput and not a TPS benchmark; on an idle chain
it correctly reads ~0. For capacity numbers use the finalized-TPS
benchmark against a running node (`scripts/benchmark_tps.py`), not this
dashboard.

## What is NOT measured

The node exports nothing else today, so the dashboard deliberately has
no panels for: validator count or consensus rounds, peer count,
mempool depth, block time, CPU/memory/disk, fees, account/contract
counts, or UBI distribution. (The previous dashboard showed constant
placeholder values for several of these; it was removed.) Adding a
panel means first exporting a real series from `src/rpc/server.rs`,
then adding it here and to the allowlist in `test.mjs`.

## Test

```bash
node monitoring/test.mjs
```

Asserts the compose wiring (Prometheus service, localhost bindings,
Grafana provisioning volume + dependency), that Prometheus scrapes
`nusa-node:8545/metrics`, that the Grafana datasource URL matches the
Prometheus service, that every dashboard expression uses only the real
series above, and that the deleted legacy/fake paths stay deleted.
