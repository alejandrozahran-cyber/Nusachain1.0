// Static wiring test for the monitoring stack. No dependencies:
//   node monitoring/test.mjs
// Asserts compose <-> prometheus <-> grafana agree with each other and
// that the dashboard only queries series the node actually exports
// (src/rpc/server.rs GET /metrics: nusa_block_height, nusa_tx_total,
// plus Prometheus' own up series).
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const monitoringDir = dirname(fileURLToPath(import.meta.url));
const root = join(monitoringDir, '..');
const read = (p) => readFileSync(join(root, p), 'utf8');

const compose = read('docker-compose.yml');
const scrape = read('monitoring/prometheus/prometheus.yml');
const datasource = read('monitoring/grafana/provisioning/datasources/prometheus.yml');
const provider = read('monitoring/grafana/provisioning/dashboards/dashboard.yml');
const dashboard = JSON.parse(
  read('monitoring/grafana/provisioning/dashboards/nusa-node.json'),
);

// --- compose: prometheus service exists and is wired like the others ---
const promBlock = compose.match(/^ {2}prometheus:\n((?:^ {4,}.*\n?|^$\n?)+)/m);
assert.ok(promBlock, 'docker-compose.yml has a prometheus service');
const prom = promBlock[1];
assert.match(prom, /image:\s*prom\/prometheus/, 'prometheus uses prom/prometheus image');
assert.match(prom, /127\.0\.0\.1:9090:9090/, 'prometheus binds localhost:9090 only');
assert.match(
  prom,
  /\.\/monitoring\/prometheus\/prometheus\.yml:\/etc\/prometheus\/prometheus\.yml:ro/,
  'prometheus mounts monitoring/prometheus/prometheus.yml read-only',
);
assert.match(prom, /prometheus_data:\/prometheus/, 'prometheus has a data volume');
assert.match(prom, /no-new-privileges:true/, 'prometheus has security_opt like other services');
assert.match(prom, /mem_limit:/, 'prometheus has mem_limit');
assert.match(prom, /pids_limit:/, 'prometheus has pids_limit');
assert.match(prom, /depends_on:\s*\n\s*- nusa-node/, 'prometheus depends_on nusa-node');
assert.match(prom, /nusa-network/, 'prometheus is on nusa-network');
assert.match(compose, /^ {2}prometheus_data:/m, 'prometheus_data volume declared');

// --- compose: grafana provisioning + dependency ---
const grafBlock = compose.match(/^ {2}grafana:\n((?:^ {4,}.*\n?|^$\n?)+)/m);
assert.ok(grafBlock, 'docker-compose.yml has a grafana service');
const graf = grafBlock[1];
assert.match(
  graf,
  /\.\/monitoring\/grafana\/provisioning:\/etc\/grafana\/provisioning:ro/,
  'grafana mounts monitoring/grafana/provisioning read-only',
);
assert.match(graf, /depends_on:\s*\n\s*- prometheus/, 'grafana depends_on prometheus');
assert.ok(
  !compose.includes('docker/grafana'),
  'compose no longer references the deleted docker/grafana tree',
);

// --- prometheus scrape config: the real node endpoint ---
assert.match(scrape, /job_name:\s*nusa-node\b/, 'scrape job nusa-node');
assert.match(scrape, /metrics_path:\s*\/metrics\b/, 'scrape path /metrics');
assert.match(scrape, /-\s*nusa-node:8545\b/, 'scrape target nusa-node:8545');
assert.match(scrape, /scrape_interval:\s*\d+s/, 'scrape interval set');

// --- grafana datasource matches the prometheus service ---
assert.match(datasource, /type:\s*prometheus/, 'datasource type prometheus');
assert.match(datasource, /url:\s*http:\/\/prometheus:9090\b/, 'datasource url http://prometheus:9090');
assert.match(datasource, /isDefault:\s*true/, 'datasource is default');
assert.match(
  provider,
  /path:\s*\/etc\/grafana\/provisioning\/dashboards/,
  'dashboard provider path matches the provisioning mount',
);

// --- dashboard: only real series, no fabricated constants ---
const allowedExprs = new Set([
  'up{job="nusa-node"}',
  'nusa_block_height',
  'nusa_tx_total',
  'rate(nusa_tx_total[5m])',
]);
assert.equal(dashboard.title, 'ZaraX Node', 'dashboard title uses public brand');
assert.ok(Array.isArray(dashboard.panels) && dashboard.panels.length > 0, 'dashboard has panels');
const exprs = dashboard.panels.flatMap((p) => (p.targets ?? []).map((t) => t.expr));
assert.ok(exprs.length > 0, 'dashboard panels have query expressions');
for (const expr of exprs) {
  assert.ok(allowedExprs.has(expr), `dashboard expr is a real series: ${expr}`);
}
for (const needed of allowedExprs) {
  assert.ok(exprs.includes(needed), `dashboard shows ${needed}`);
}

// The old fabricated dashboard constants must not reappear anywhere in
// monitoring/ (this file builds the strings dynamically so the grep in
// CI/manual checks over monitoring/ stays clean too).
const fabricated = [['500', '00'].join(''), ['123', '45'].join('')];
const walk = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
for (const file of walk(monitoringDir)) {
  if (file === fileURLToPath(import.meta.url)) continue;
  const body = readFileSync(file, 'utf8');
  for (const bad of fabricated) {
    assert.ok(!body.includes(bad), `${file} must not contain fabricated constant ${bad}`);
  }
}

// --- deleted legacy stays deleted (no unused code in monitoring/) ---
for (const gone of [
  'archive/monitoring',
  'docker/grafana',
  'docker/prometheus',
  'monitoring/economics.py',
  'monitoring/enterprise_security.go',
  'monitoring/metrics.go',
  'monitoring/security.go',
]) {
  assert.ok(!existsSync(join(root, gone)), `${gone} stays deleted`);
}
for (const file of walk(monitoringDir)) {
  assert.ok(!/\.(go|py)$/.test(file), `no legacy code file in monitoring/: ${file}`);
}

console.log(
  `monitoring/test.mjs: OK (${dashboard.panels.length} panels, exprs: ${[...new Set(exprs)].join(', ')})`,
);
