import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  sanitizeApiBase,
  detectSearchType,
  formatNusaUnits,
  formatUbiClaim,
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
  parseHashRoute,
  buildHashRoute,
  airdropStatusFromSupply,
  airdropEligibilityVerdict,
  buildShareUrl,
  pageWindow,
  filterValidators,
  TOKEN_ALLOCATION,
  MAX_SUPPLY_NUSA,
  HALVING_INTERVAL,
  PUBLIC_EMISSION_NUSA,
  COMMUNITY_AIRDROP_NUSA,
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
  const txHash = "0x" + "ab".repeat(32);
  assert.deepEqual(detectSearchType(`  ${txHash} `), { type: "tx", value: txHash });
  const ethAddr = "0x" + "cd".repeat(20);
  assert.deepEqual(detectSearchType(ethAddr), { type: "address", value: ethAddr });
  // Ambiguous 0x lengths are rejected, never guessed as a tx.
  assert.equal(detectSearchType("0xabcdef123456").type, "invalid");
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

test("computeBlockRewardNusa follows 1,400,000-block halving schedule (node constants)", () => {
  assert.equal(HALVING_INTERVAL, 1_400_000);
  assert.equal(computeBlockRewardNusa(1), 5);
  assert.equal(computeBlockRewardNusa(1_400_000), 5);
  assert.equal(computeBlockRewardNusa(1_400_001), 2.5);
  assert.equal(computeBlockRewardNusa(2_800_001), 1.25);
  assert.equal(computeBlockRewardNusa(4_200_001), 0.625);
  assert.equal(computeBlockRewardNusa(88_200_001), 0);
});

test("token allocation sums to the 19M hard cap (dev 2 + Founder 1 + community 2 + emission 14)", () => {
  const total = TOKEN_ALLOCATION.reduce((n, row) => n + row.amountNusa, 0);
  assert.equal(total, MAX_SUPPLY_NUSA);
  assert.equal(MAX_SUPPLY_NUSA, 19_000_000);
  assert.equal(COMMUNITY_AIRDROP_NUSA, 2_000_000);
  assert.equal(PUBLIC_EMISSION_NUSA, 14_000_000);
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

  const schedule = buildHalvingSchedule(1_400_005);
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

  // Required UI landmarks and theme tokens. Batch 82: rejected
  // logo SVGs and external font CDN are gone; clean ZaraX wordmark.
  assert.doesNotMatch(html, /assets\/(nusa|nusd)\.svg/);
  assert.doesNotMatch(html, /fonts\.googleapis|fonts\.gstatic/);
  assert.doesNotMatch(html, /Zarax/);
  assert.match(html, /Zara<span class="brand-x">X<\/span>/);
  assert.match(html, /data-tab="airdrop"/);
  assert.match(html, /id="airdropCheckForm"/);
  assert.match(html, /id="allocationList"/);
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
    "airdropBalance",
    "airdropCheckResult",
    "kpiAirdropLocked",
    "detailDrawer",
    "settingsModal",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Missing element id="${id}" in index.html`);
  }

  assert.match(css, /#F4A6C1/i);
  assert.match(css, /#D98BA8/i);
  assert.match(css, /#D6B77A/i);
  assert.match(css, /#241923/i);
  assert.doesNotMatch(css, /#FF2E93/i);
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

test("parseHashRoute/buildHashRoute deep links (batch 82)", () => {
  assert.deepEqual(parseHashRoute("#/block/120"), { kind: "block", value: "120" });
  const tx = "0x" + "ef".repeat(32);
  assert.deepEqual(parseHashRoute(buildHashRoute("tx", tx)), { kind: "tx", value: tx });
  assert.deepEqual(parseHashRoute("#/address/system%3Acommunity-airdrop"), {
    kind: "address",
    value: "system:community-airdrop",
  });
  assert.deepEqual(parseHashRoute("#/tab/airdrop"), { kind: "tab", value: "airdrop" });
  assert.equal(parseHashRoute("#/tab/nope"), null);
  assert.equal(parseHashRoute("#/block/abc"), null);
  assert.equal(parseHashRoute(""), null);
  assert.equal(parseHashRoute("#/tx/0x1234"), null);
});

test("airdrop status is honest: constants known, live figures unknown without API", () => {
  const offline = airdropStatusFromSupply(null);
  assert.equal(offline.allocationNusa, 2_000_000);
  assert.equal(offline.cliffMonths, 6);
  assert.equal(offline.releaseMonths, 24);
  assert.equal(offline.hasLiveData, false);
  assert.equal(offline.balance, null);
  assert.equal(offline.locked, null);
  assert.equal(offline.genesisTimestamp, null);

  const live = airdropStatusFromSupply({
    community_airdrop_allocation: "2000000000000000000",
    community_airdrop_balance: "2000000000000000000",
    community_airdrop_vested: "0",
    community_airdrop_released: "0",
    community_airdrop_unlocked: "0",
    community_airdrop_locked: "2000000000000000000",
    vesting_cliff_months: 6,
    vesting_release_months: 24,
    genesis_timestamp: 0,
  });
  assert.equal(live.hasLiveData, true);
  assert.equal(live.locked, "2000000000000000000");
  assert.equal(live.genesisTimestamp, null); // 0 = not started, not a date
});

test("airdrop eligibility verdict never promises eligibility or an amount", () => {
  const invalid = airdropEligibilityVerdict("bukan-alamat", null);
  assert.equal(invalid.status, "invalid-address");
  assert.equal(invalid.eligible, null);

  const system = airdropEligibilityVerdict("system:community-airdrop", null);
  assert.equal(system.status, "invalid-address");

  const addr = "nusa1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
  const unknown = airdropEligibilityVerdict(addr, null);
  assert.equal(unknown.status, "not-yet-determinable");
  assert.equal(unknown.eligible, null);
  assert.match(unknown.message, /belum dapat ditentukan/);
  assert.match(unknown.message, /bukan janji alokasi/);

  const withFacts = airdropEligibilityVerdict(addr, {
    balance: "5000000000000",
    historyCount: 3,
  });
  assert.equal(withFacts.eligible, null);
  assert.match(withFacts.message, /5 ZRAX/);
  assert.match(withFacts.message, /3 aktivitas/);
});

test("batch83 buildShareUrl only honours http(s) origins and known routes", () => {
  assert.equal(
    buildShareUrl("https://scan.example", "/index.html", "#/block/42"),
    "https://scan.example/index.html#/block/42"
  );
  assert.equal(buildShareUrl("javascript:alert(1)", "/", "#/tx/0xabc"), "#/tx/0xabc");
  assert.equal(buildShareUrl("https://scan.example", "/", "#/evil/x"), null);
  assert.equal(buildShareUrl("", "", ""), null);
});

test("batch83 pageWindow paginates without inventing rows", () => {
  const items = Array.from({ length: 95 }, (_, i) => i);
  const first = pageWindow(items, 40, 40);
  assert.equal(first.visible.length, 40);
  assert.equal(first.hasMore, true);
  const all = pageWindow(items, 999, 40);
  assert.equal(all.visible.length, 95);
  assert.equal(all.hasMore, false);
  assert.deepEqual(pageWindow(null, 40, 40), { visible: [], shown: 0, total: 0, hasMore: false });
});

test("batch83 filterValidators matches address and status, empty query = all", () => {
  const vals = [
    { address: "nusa1aaa", status: "active" },
    { address: "nusa1bbb", status: "suspended", jailed: true },
  ];
  assert.equal(filterValidators(vals, "").length, 2);
  assert.deepEqual(filterValidators(vals, "BBB").map((v) => v.address), ["nusa1bbb"]);
  assert.deepEqual(filterValidators(vals, "jailed").map((v) => v.address), ["nusa1bbb"]);
  assert.equal(filterValidators(vals, "zzz").length, 0);
});

test("batch83 explorer exposes share/filter/WZRAX UI wired to real data", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  const js = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  assert.match(html, /id="drawerShareBtn"/);
  assert.match(html, /id="validatorFilterInput"/);
  assert.match(js, /0xTOKEN_WZRAX/);
  assert.match(js, /buildShareUrl\(window\.location\.origin/);
});

test("explorer does not present stale index or failed history as live data", () => {
  const app = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  assert.match(app, /statusData\.stale \? "connecting" : "online"/);
  assert.match(app, /Activity history unavailable/);
  assert.doesNotMatch(app, /catch\(\(\) => \(\{ history: \[\] \}\)\)/);
  assert.match(app, /d\.hash === b\.hash/);
  assert.doesNotMatch(app, /blockDetailsCache/);
  assert.match(app, /requestId !== state\.drawerGeneration/);
  assert.match(app, /requestId !== state\.endpointGeneration/);
});

test("ecosystem deep link, read-only module catalogue and malformed hash", () => {
  assert.deepEqual(parseHashRoute("#/tab/ecosystem"), {kind:"tab", value:"ecosystem"});
  assert.equal(parseHashRoute("#/tab/%ZZ"), null);
  const app = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  assert.match(html, /data-panel="ecosystem"/);
  assert.ok(app.includes("/api/modules/" + "$" + "{key}"));
});

test("UBI claim preview is exact and qualified, with honest older-node fallback", () => {
  assert.equal(formatUbiClaim({claim_amount_preview:"100000000001", claim_amount_locked_today:true}), "0.100000000001 ZRAX / 24h (locked today)");
  assert.equal(formatUbiClaim({claim_amount_preview:"0", claim_amount_locked_today:false, daily_claim_amount:"5000000000000"}), "0 ZRAX / 24h (estimate)");
  assert.equal(formatUbiClaim({daily_claim_amount:"5000000000000"}), "5 ZRAX / 24h (last reported; not guaranteed)");
  assert.equal(formatUbiClaim(null), UNKNOWN_LABEL);
});
