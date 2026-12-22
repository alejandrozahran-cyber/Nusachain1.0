import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  sanitizeApiBase,
  detectSearchType,
  formatNusaUnits,
  truncateHash,
  formatRelativeAge,
  computeBlockRewardNusa,
  computeFeeSplit,
  classifyTxBadge,
  computeNetworkMetrics,
  buildActivityChartSeries,
  buildHalvingSchedule,
  resolveProposerLabel,
  honestTxStatus,
  buildEventsWsUrl,
  nextReconnectDelayMs,
  UNKNOWN_LABEL,
} from "./app.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("sanitizeApiBase enforces SSRF/XSS protections", () => {
  assert.equal(sanitizeApiBase(""), "");
  assert.equal(sanitizeApiBase("/api"), "/api");
  assert.equal(sanitizeApiBase("/explorer/"), "/explorer");
  assert.equal(sanitizeApiBase("http://127.0.0.1:8090"), "http://127.0.0.1:8090");
  assert.equal(sanitizeApiBase("http://localhost:8545/"), "http://localhost:8545");
  assert.equal(sanitizeApiBase("https://explorer.nusa.chain", "https://explorer.nusa.chain"), "https://explorer.nusa.chain");

  // Query param mode rejects external hosts
  assert.equal(sanitizeApiBase("https://evil.example/api", "https://explorer.nusa.chain", false), null);
  // Settings modal mode accepts explicit https://
  assert.equal(sanitizeApiBase("https://rpc.nusa.chain/", "https://explorer.nusa.chain", true), "https://rpc.nusa.chain");

  // Always rejects dangerous schemes and path traversal
  assert.equal(sanitizeApiBase("javascript:alert(1)"), null);
  assert.equal(sanitizeApiBase("data:text/html,hi"), null);
  assert.equal(sanitizeApiBase("//evil.com/api"), null);
  assert.equal(sanitizeApiBase("/api/../secret"), null);
  assert.equal(sanitizeApiBase("/api\\secret"), null);
  assert.equal(sanitizeApiBase("http://169.254.169.254", "https://explorer.nusa.chain", true), null);
});

test("detectSearchType classifies block height, tx hash, and addresses", () => {
  assert.deepEqual(detectSearchType("0"), { type: "block", value: "0" });
  assert.deepEqual(detectSearchType("190000"), { type: "block", value: "190000" });
  assert.deepEqual(detectSearchType("  0xabcdef123456 "), { type: "tx", value: "0xabcdef123456" });
  assert.deepEqual(detectSearchType("nusa1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"), {
    type: "address",
    value: "nusa1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
  });
  assert.deepEqual(detectSearchType("system:ubi-pool"), { type: "address", value: "system:ubi-pool" });
  assert.equal(detectSearchType("").type, "invalid");
  assert.equal(detectSearchType("not-an-address!").type, "invalid");
});

test("formatNusaUnits formats 12-decimal and 6-decimal BigInt values without precision loss", () => {
  assert.equal(formatNusaUnits("0"), "0");
  assert.equal(formatNusaUnits("1000000000000"), "1");
  assert.equal(formatNusaUnits("50000000000000"), "50");
  assert.equal(formatNusaUnits("12500000000000"), "12.5");
  // 19,000,000 ZRAX exceeds JS Number.MAX_SAFE_INTEGER in base units (1.9e19)
  assert.equal(formatNusaUnits("19000000000000000000"), "19,000,000");
  assert.equal(formatNusaUnits("1234567", 6, 2), "1.23");
});

test("computeBlockRewardNusa follows 1,600,000-block halving schedule (batch 71)", () => {
  assert.equal(computeBlockRewardNusa(1), 5);
  assert.equal(computeBlockRewardNusa(1_600_000), 5);
  assert.equal(computeBlockRewardNusa(1_600_001), 2.5);
  assert.equal(computeBlockRewardNusa(3_200_001), 1.25);
  assert.equal(computeBlockRewardNusa(4_800_001), 0.625);
  assert.equal(computeBlockRewardNusa(100_800_001), 0);
});

test("computeFeeSplit preserves total fee in pre- and post-deflation modes", () => {
  const pre = computeFeeSplit("1000000", false);
  assert.equal(pre.ubi, 300_000n);
  assert.equal(pre.burned, 0n);
  assert.equal(pre.validator, 700_000n);
  assert.equal(pre.validator + pre.ubi + pre.burned, 1_000_000n);

  const post = computeFeeSplit("1000000", true);
  assert.equal(post.ubi, 300_000n);
  assert.equal(post.burned, 500_000n);
  assert.equal(post.validator, 200_000n);
  assert.equal(post.validator + post.ubi + post.burned, 1_000_000n);
});

test("classifyTxBadge maps native txs and L1 module routes cleanly", () => {
  assert.equal(classifyTxBadge({ hash: "0x1", kind: "tx" }).label, "Transfer");
  assert.equal(classifyTxBadge({ kind: "module_op", path: "/ubi/claim" }).label, "UBI Claim");
  assert.equal(classifyTxBadge({ kind: "module_op", path: "/dex/swap" }).label, "DEX Swap");
  assert.equal(classifyTxBadge({ kind: "module_op", path: "/staking/delegate" }).label, "Stake");
  assert.equal(classifyTxBadge({ kind: "module_op", path: "/wasm/deploy" }).label, "Wasm Deploy");
  assert.equal(classifyTxBadge({ kind: "module_op", path: "/stablecoin/mint" }).label, "ZRAXD Mint");
  assert.equal(classifyTxBadge({ kind: "module_op", path: "/bridge/unlock" }).label, "Bridge");
});

test("computeNetworkMetrics, buildActivityChartSeries, and buildHalvingSchedule handle edge cases", () => {
  assert.deepEqual(computeNetworkMetrics([]), {
    tipHeight: null,
    avgBlockTimeSec: null,
    tps: 0,
    windowTxCount: 0,
    latestBlockTxCount: 0,
  });

  const blocks = [
    { height: 12, ts: 1030, tx_count: 4 },
    { height: 11, ts: 1020, tx_count: 6 },
    { height: 10, ts: 1010, tx_count: 2 },
    { height: 0, ts: 0, tx_count: 0 },
  ];
  const m = computeNetworkMetrics(blocks);
  assert.equal(m.tipHeight, 12);
  assert.equal(m.avgBlockTimeSec, 10);
  assert.equal(m.windowTxCount, 12);
  assert.equal(m.latestBlockTxCount, 4);
  assert.equal(m.tps, 10 / 20);

  const series = buildActivityChartSeries(blocks, 3);
  assert.deepEqual(series.map((s) => s.height), [10, 11, 12]);

  const schedule = buildHalvingSchedule(1_600_005);
  assert.equal(schedule[0].status, "completed");
  assert.equal(schedule[1].status, "active");
  assert.equal(schedule[1].reward, 2.5);
  assert.equal(schedule[2].status, "upcoming");

  assert.equal(truncateHash("0x1234567890abcdef", 6, 4), "0x1234…cdef");
  assert.equal(formatRelativeAge(1000, 1012), "12s ago");
});

test("HTML, CSS, CSP, and Docker static security & integrity checks", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(__dirname, "styles.css"), "utf8");
  const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");

  // Strict CSP without 'unsafe-inline' for script-src
  assert.match(html, /http-equiv="Content-Security-Policy"/);
  assert.match(html, /script-src 'self'/);
  assert.doesNotMatch(html, /script-src[^"]*unsafe-inline/);

  // Zero inline <script> bodies, zero inline <style> blocks, zero inline style= or on*= handlers
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i);
  assert.doesNotMatch(html, /<style[\s>]/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);

  // Zero innerHTML usage inside app.js (XSS hygiene)
  assert.doesNotMatch(appJs, /\.innerHTML\s*=/);

  // Required UI landmarks and theme tokens
  assert.match(html, /href="assets\/nusa\.svg"/);
  assert.match(html, /href="\.\.\/web-wallet\/index\.html"/);
  for (const id of [
    "networkBadge",
    "globalSearchInput",
    "kpiHeight",
    "kpiTps",
    "kpiSupply",
    "kpiUbiBalance",
    "activityChart",
    "overviewBlocksList",
    "overviewTxsList",
    "validatorsTableBody",
    "halvingScheduleBody",
    "detailDrawer",
    "settingsModal",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Missing element id="${id}" in index.html`);
  }

  assert.match(css, /#FF2E93/i);
  assert.match(css, /#09090B/i);
  assert.match(css, /Poppins/);
  assert.match(css, /JetBrains Mono/);
  assert.match(css, /tabular-nums/);

  // Docker packaging includes new static assets
  const dockerfile = fs.readFileSync(path.resolve(__dirname, "../docker/Dockerfile.explorer"), "utf8");
  assert.match(dockerfile, /explorer-frontend\/styles\.css/);
  assert.match(dockerfile, /explorer-frontend\/app\.js/);
});

test("proposer label is never fabricated from the validator set", () => {
  // Only a proposer actually reported on the block is shown.
  assert.equal(resolveProposerLabel({ height: 7, proposer: "nusa1abc" }), "nusa1abc");
  assert.equal(resolveProposerLabel({ height: 7, proposer: "  nusa1abc  " }), "nusa1abc");
  // Absent/empty/non-string proposer => unknown, for every height (no height % validators).
  for (const height of [0, 1, 2, 3, 100, 190001]) {
    assert.equal(resolveProposerLabel({ height }), null);
    assert.equal(resolveProposerLabel({ height, proposer: "" }), null);
    assert.equal(resolveProposerLabel({ height, proposer: null }), null);
  }
  assert.equal(resolveProposerLabel(null), null);
  assert.equal(resolveProposerLabel(undefined), null);
  assert.equal(UNKNOWN_LABEL, "— tidak diketahui");

  // Grep-verifiable: no modulo-validator derivation or invented consensus labels remain.
  const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  assert.doesNotMatch(appJs, /active_validators\[.*%|height.*%.*active/);
  assert.doesNotMatch(appJs, /BFT Round-Robin|BFT Quorum|Local \/ BFT|committed on BFT vote|Equal Weight/);
});

test("absent tx status is unknown, never success", () => {
  assert.equal(honestTxStatus("success"), "success");
  assert.equal(honestTxStatus("failed"), "failed");
  assert.equal(honestTxStatus(undefined), "tidak diketahui");
  assert.equal(honestTxStatus(null), "tidak diketahui");
  assert.equal(honestTxStatus(""), "tidak diketahui");
  assert.equal(honestTxStatus("recorded"), "tidak diketahui");
});

test("buildEventsWsUrl derives ws/wss tip stream, rejects non-absolute bases", () => {
  assert.equal(
    buildEventsWsUrl("http://127.0.0.1:8545"),
    "ws://127.0.0.1:8545/events/ws",
  );
  assert.equal(
    buildEventsWsUrl("https://rpc.example.com/"),
    "wss://rpc.example.com/events/ws",
  );
  assert.equal(
    buildEventsWsUrl("http://127.0.0.1:8545/node"),
    "ws://127.0.0.1:8545/node/events/ws",
  );
  // Relative bases and junk stay on the long-poll fallback.
  assert.equal(buildEventsWsUrl("/api"), null);
  assert.equal(buildEventsWsUrl(""), null);
  assert.equal(buildEventsWsUrl(null), null);
  assert.equal(buildEventsWsUrl("ftp://example.com"), null);
});

test("nextReconnectDelayMs is bounded exponential backoff", () => {
  assert.equal(nextReconnectDelayMs(0), 1000);
  assert.equal(nextReconnectDelayMs(1), 2000);
  assert.equal(nextReconnectDelayMs(2), 4000);
  assert.equal(nextReconnectDelayMs(5), 30000);
  assert.equal(nextReconnectDelayMs(100), 30000);
  assert.equal(nextReconnectDelayMs(-3), 1000);
  assert.equal(nextReconnectDelayMs(undefined), 1000);
});
