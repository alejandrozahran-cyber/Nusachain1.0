// ZaraX Scan — ZaraX Block Explorer Frontend (ES Module, Zero Dependencies)
// Safe DOM rendering only (textContent / createElement / createElementNS). No innerHTML on API data.

export const NUSA_DECIMALS = 12;
export const NUSA_UNIT = 1_000_000_000_000n;
export const MAX_SUPPLY_NUSA = 19_000_000;
// Batch 82: aligned with the node constants (src/core/state.rs) —
// reward 5 ZRAX halving every 1,400,000 blocks over 63 eras, exact
// public emission 14,000,000; genesis dev 2M + Founder 1M +
// community airdrop 2M. 2 + 1 + 2 + 14 = 19M hard cap.
export const HALVING_INTERVAL = 1_400_000;
export const INITIAL_BLOCK_REWARD_NUSA = 5;
export const LAST_EMISSION_HEIGHT = 88_200_000;
export const DEV_FUND_NUSA = 2_000_000;
export const FOUNDER_NUSA = 1_000_000;
export const COMMUNITY_AIRDROP_NUSA = 2_000_000;
export const PUBLIC_EMISSION_NUSA = 14_000_000;
export const TOKEN_ALLOCATION = Object.freeze([
  { key: "dev", label: "Dev fund (genesis, vesting)", amountNusa: DEV_FUND_NUSA },
  { key: "founder", label: "Founder (genesis, vesting)", amountNusa: FOUNDER_NUSA },
  { key: "community", label: "Community airdrop (genesis, vesting)", amountNusa: COMMUNITY_AIRDROP_NUSA },
  { key: "emission", label: "Public emission (block rewards)", amountNusa: PUBLIC_EMISSION_NUSA },
]);
export const AIRDROP_VESTING_CLIFF_MONTHS = 6;
export const AIRDROP_VESTING_RELEASE_MONTHS = 24;
export const UBI_DAILY_CLAIM_NUSA = 5;
export const CHAIN_ID_MAINNET = "1313376900";

const STORAGE_KEYS = {
  apiBase: "nusa-explorer-api",
  rpcBase: "nusa-explorer-rpc",
  recent: "nusa-explorer-recent",
};

/**
 * Sanitize an Explorer API or Node RPC base URL.
 * Rejects javascript:, data:, protocol-relative //, backslashes, and path traversal.
 * By default (for untrusted query parameters), allows only empty string, relative paths,
 * same-origin URLs, or loopback hosts. When allowExternalHttps is true (Settings modal),
 * explicit https:// origins are also accepted.
 */
export function sanitizeApiBase(raw, currentOrigin = "", allowExternalHttps = false) {
  if (raw === null || raw === undefined) return null;
  const trimmed = String(raw).trim().replace(/\/$/, "");
  if (trimmed === "") return "";
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    if (trimmed.includes("\\") || trimmed.includes("..")) return null;
    return trimmed;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (currentOrigin && currentOrigin !== "null" && parsed.origin === currentOrigin) {
    return (parsed.origin + parsed.pathname).replace(/\/$/, "");
  }
  const host = parsed.hostname.toLowerCase();
  if (host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1") {
    return (parsed.origin + (parsed.pathname === "/" ? "" : parsed.pathname)).replace(/\/$/, "");
  }
  if (allowExternalHttps && parsed.protocol === "https:") {
    return (parsed.origin + (parsed.pathname === "/" ? "" : parsed.pathname)).replace(/\/$/, "");
  }
  return null;
}

/**
 * Detect what blockchain entity a user search query represents.
 */
export function detectSearchType(rawQuery) {
  const q = String(rawQuery ?? "").trim();
  if (!q) {
    return { type: "invalid", value: "", reason: "Enter a block height, tx hash (0x…), or address (nusa1…)." };
  }
  if (/^\d+$/.test(q)) {
    return { type: "block", value: q };
  }
  // 0x + 64 hex is a tx hash; 0x + 40 hex is an EVM-style
  // address/contract. Anything else 0x-prefixed is ambiguous and
  // rejected instead of being guessed as a tx.
  if (/^0x[0-9a-fA-F]{64}$/.test(q)) {
    return { type: "tx", value: q };
  }
  if (/^0x[0-9a-fA-F]{40}$/.test(q)) {
    return { type: "address", value: q };
  }
  if (/^nusa1[a-z0-9]{6,}$/.test(q) || /^system:[a-z0-9_-]+$/.test(q)) {
    return { type: "address", value: q };
  }
  return {
    type: "invalid",
    value: q,
    reason: "Unrecognized format. Expected block height (digits), tx hash (0x + 64 hex), address (nusa1… / 0x + 40 hex / system:…).",
  };
}

/**
 * Format integer base units into human-readable decimal tokens using BigInt (zero precision loss).
 */
export function formatNusaUnits(rawUnits, decimals = NUSA_DECIMALS, maxFrac = 4) {
  let val;
  try {
    val = typeof rawUnits === "bigint" ? rawUnits : BigInt(String(rawUnits ?? "0").trim() || "0");
  } catch {
    return "0";
  }
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const divisor = 10n ** BigInt(decimals);
  const whole = abs / divisor;
  const rem = abs % divisor;

  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  if (decimals === 0 || maxFrac === 0 || rem === 0n) {
    return `${neg ? "-" : ""}${wholeFormatted}`;
  }
  const fracPadded = rem.toString().padStart(decimals, "0").slice(0, maxFrac).replace(/0+$/, "");
  if (!fracPadded) {
    return `${neg ? "-" : ""}${wholeFormatted}`;
  }
  return `${neg ? "-" : ""}${wholeFormatted}.${fracPadded}`;
}

// Render only the chain-reported claim preview (no guessed 5-ZRAX payout).
export function formatUbiClaim(ubi) {
  const raw = ubi?.claim_amount_preview ?? ubi?.daily_claim_amount;
  if (raw === null || raw === undefined ||
      (typeof raw === "number" && !Number.isSafeInteger(raw)) ||
      !/^\d+$/.test(String(raw))) return UNKNOWN_LABEL;
  const isPreview = ubi.claim_amount_preview !== null && ubi.claim_amount_preview !== undefined;
  const qualifier = isPreview
    ? (ubi.claim_amount_locked_today === true ? "locked today" : "estimate")
    : "last reported; not guaranteed";
  return `${formatNusaUnits(raw, NUSA_DECIMALS, NUSA_DECIMALS)} ZRAX / 24h (${qualifier})`;
}

export function formatWholeNusaNumber(num) {
  const n = Number(num);
  if (!Number.isFinite(n)) return "0";
  return n.toLocaleString("en-US", { maximumFractionDigits: 4 });
}

export function truncateHash(str, head = 10, tail = 6) {
  const s = String(str ?? "");
  if (!s) return "—";
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

export function formatRelativeAge(tsSec, nowSec = Math.floor(Date.now() / 1000)) {
  const ts = Number(tsSec);
  if (!Number.isFinite(ts) || ts <= 0) return "genesis";
  const diff = Math.max(0, Math.floor(nowSec - ts));
  if (diff < 2) return "just now";
  if (diff < 60) return `${diff}s ago`;
  const mins = Math.floor(diff / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

export function formatTimestampUtc(tsSec) {
  const ts = Number(tsSec);
  if (!Number.isFinite(ts) || ts <= 0) return "Genesis (0)";
  try {
    return new Date(ts * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
  } catch {
    return String(ts);
  }
}

/**
 * Deterministic ZRAX block reward for a given height (batch 71,
 * option A): 5 ZRAX halving every 1,400,000 blocks, BFT
 * validators only (PoW mining disabled). Display value; the
 * node schedule is exact to the base unit (floored-cumulative
 * era emission + 26-unit final sweep, total exactly 14M).
 */
export function computeBlockRewardNusa(height) {
  const h = Math.max(1, Number(height) || 1);
  if (h > LAST_EMISSION_HEIGHT) return 0;
  const epoch = Math.floor((h - 1) / HALVING_INTERVAL);
  return INITIAL_BLOCK_REWARD_NUSA / (2 ** epoch);
}

/**
 * Exact BigInt split of transaction gas fees per ZRAX tokenomics:
 * - Pre-deflation (< 9.5M minted): 70% Validator / 30% UBI Pool / 0% Burn
 * - Post-deflation (>= 9.5M minted): 20% Validator / 30% UBI Pool / 50% Burn
 */
export function computeFeeSplit(feeBaseUnits, deflationActive = false) {
  let fee;
  try {
    fee = typeof feeBaseUnits === "bigint"
      ? feeBaseUnits
      : BigInt(String(feeBaseUnits ?? "0").trim() || "0");
  } catch {
    fee = 0n;
  }
  if (fee < 0n) fee = 0n;

  const ubi = (fee * 30n) / 100n;
  const burned = deflationActive ? (fee * 50n) / 100n : 0n;
  const validator = fee - ubi - burned;

  return {
    total: fee,
    validator,
    ubi,
    burned,
    validatorPct: deflationActive ? 20 : 70,
    ubiPct: 30,
    burnedPct: deflationActive ? 50 : 0,
  };
}

/**
 * Map a native transaction or module operation into a styled Explorer type badge.
 */
export function classifyTxBadge(item) {
  const kind = String(item?.kind || "").toLowerCase();
  const path = String(item?.path || "").toLowerCase();

  if (!path && (kind === "" || kind === "tx" || kind === "tx_in" || kind === "tx_out" || item?.hash)) {
    return { label: "Transfer", variant: "emerald", filterKey: "transfer" };
  }
  if (path.includes("/ubi")) {
    return { label: "UBI Claim", variant: "cyan", filterKey: "ubi" };
  }
  if (path.includes("/dex")) {
    return { label: "DEX Swap", variant: "rose", filterKey: "dex" };
  }
  if (path.includes("/stak") || path.includes("/validator")) {
    return { label: "Stake", variant: "violet", filterKey: "stake" };
  }
  if (path.includes("/wasm") || path.includes("/vm") || path.includes("/contract")) {
    return { label: "Wasm Deploy", variant: "amber", filterKey: "wasm" };
  }
  if (path.includes("/stablecoin") || path.includes("/vault") || path.includes("/nusd")) {
    return { label: "ZRAXD Mint", variant: "emerald", filterKey: "nusd" };
  }
  if (path.includes("/lending")) {
    return { label: "Lending", variant: "cyan", filterKey: "other" };
  }
  if (path.includes("/bridge")) {
    return { label: "Bridge", variant: "violet", filterKey: "other" };
  }
  if (path.includes("/gov")) {
    return { label: "Governance", variant: "chrome", filterKey: "other" };
  }
  if (path.includes("/token")) {
    return { label: "Token", variant: "rose", filterKey: "other" };
  }
  return { label: "Module Op", variant: "chrome", filterKey: "other" };
}

/**
 * Compute live TPS, average block time, and observed tx counts from recent blocks (newest first or arbitrary order).
 */
export function computeNetworkMetrics(blocks) {
  if (!Array.isArray(blocks) || blocks.length === 0) {
    return { tipHeight: null, avgBlockTimeSec: null, tps: 0, windowTxCount: 0, latestBlockTxCount: 0 };
  }
  const sorted = [...blocks].sort((a, b) => Number(b.height) - Number(a.height));
  const tipHeight = Number(sorted[0].height);
  const latestBlockTxCount = Number(sorted[0].tx_count || 0);
  const windowTxCount = sorted.reduce((acc, b) => acc + Number(b.tx_count || 0), 0);

  // Exclude genesis (ts === 0) when computing active block production intervals.
  const timed = sorted.filter((b) => Number(b.ts) > 0);
  let avgBlockTimeSec = null;
  let tps = 0;

  if (timed.length >= 2) {
    const newestTs = Number(timed[0].ts);
    const oldestTs = Number(timed[timed.length - 1].ts);
    const span = newestTs - oldestTs;
    const intervals = timed.length - 1;
    if (span > 0 && intervals > 0) {
      avgBlockTimeSec = span / intervals;
      // Tx count excluding the oldest boundary block across `span` seconds
      const txInSpan = timed.slice(0, -1).reduce((acc, b) => acc + Number(b.tx_count || 0), 0);
      tps = txInSpan / span;
    }
  }

  return { tipHeight, avgBlockTimeSec, tps, windowTxCount, latestBlockTxCount };
}

/**
 * Prepare chronological activity points for the SVG bar chart.
 */
export function buildActivityChartSeries(blocks, maxPoints = 18) {
  if (!Array.isArray(blocks) || blocks.length === 0) return [];
  const sortedDesc = [...blocks].sort((a, b) => Number(b.height) - Number(a.height));
  return sortedDesc
    .slice(0, maxPoints)
    .reverse()
    .map((b) => ({
      height: Number(b.height),
      txCount: Number(b.tx_count || 0),
      ts: Number(b.ts || 0),
    }));
}

/**
 * Build deterministic halving schedule table data for epochs 0..5.
 */
export function buildHalvingSchedule(currentHeight = 0) {
  const h = Math.max(1, Number(currentHeight) || 1);
  const activeEpoch = Math.floor((h - 1) / HALVING_INTERVAL);
  const rows = [];
  for (let epoch = 0; epoch < 6; epoch++) {
    const startBlock = epoch * HALVING_INTERVAL + 1;
    const endBlock = (epoch + 1) * HALVING_INTERVAL;
    const reward = INITIAL_BLOCK_REWARD_NUSA / (2 ** epoch);
    const validatorShare = reward * 0.98;
    const ubiShare = reward * 0.02;
    let status = "upcoming";
    if (epoch < activeEpoch) status = "completed";
    else if (epoch === activeEpoch) status = "active";
    rows.push({
      epoch,
      startBlock,
      endBlock,
      reward,
      validatorShare,
      ubiShare,
      status,
    });
  }
  return rows;
}

export const UNKNOWN_LABEL = "— tidak diketahui";

/**
 * Honest proposer label: only the proposer actually reported for the block.
 * Never derive/invent one (e.g. from the active validator set by height) —
 * when the block carries no proposer, the proposer is unknown (null).
 */
export function resolveProposerLabel(block) {
  const proposer = block?.proposer;
  return typeof proposer === "string" && proposer.trim() ? proposer.trim() : null;
}

/** Honest tx status: absent/unrecognized status is unknown, never "success". */
export function honestTxStatus(status) {
  const st = typeof status === "string" ? status.trim().toLowerCase() : "";
  return st === "success" || st === "failed" ? st : "tidak diketahui";
}

/**
 * Batch 61: websocket URL for the node's /events/ws tip stream,
 * derived from the RPC base (http->ws, https->wss). Returns null
 * when the base cannot carry a websocket (relative path, junk),
 * in which case the caller stays on the long-poll fallback.
 */
export function buildEventsWsUrl(rpcBase) {
  if (typeof rpcBase !== "string" || !rpcBase.trim()) return null;
  let url;
  try {
    url = new URL(rpcBase.trim());
  } catch {
    return null;
  }
  if (url.protocol === "http:") url.protocol = "ws:";
  else if (url.protocol === "https:") url.protocol = "wss:";
  else return null;
  url.pathname = `${url.pathname.replace(/\/+$/, "")}/events/ws`;
  url.search = "";
  url.hash = "";
  return url.toString();
}

/**
 * Bounded reconnect backoff for the tip stream: 1s doubling to a
 * 30s cap. Attempt 0 (first failure) waits 1s.
 */
export function nextReconnectDelayMs(attempt) {
  const n = Number.isFinite(attempt) && attempt > 0 ? Math.floor(attempt) : 0;
  return Math.min(1000 * 2 ** n, 30000);
}

export const EXPLORER_TABS = Object.freeze([
  "overview",
  "blocks",
  "transactions",
  "validators",
  "tokenomics",
  "airdrop",
  "ecosystem",
]);

/**
 * Batch 82 deep links: #/block/<height>, #/tx/<hash>,
 * #/address/<addr>, #/tab/<tab>. Unknown hashes return null so the
 * caller leaves the current view alone instead of guessing.
 */
export function parseHashRoute(hash) {
  const raw = String(hash ?? "").replace(/^#\/?/, "");
  if (!raw) return null;
  const [kind, ...rest] = raw.split("/");
  let value;
  try { value = decodeURIComponent(rest.join("/")); } catch { return null; }
  if (kind === "block" && /^\d+$/.test(value)) return { kind: "block", value };
  if (kind === "tx" && /^0x[0-9a-fA-F]{64}$/.test(value)) return { kind: "tx", value };
  if (
    kind === "address" &&
    (/^nusa1[a-z0-9]{6,}$/.test(value) ||
      /^0x[0-9a-fA-F]{40}$/.test(value) ||
      /^system:[a-z0-9_-]+$/.test(value))
  ) {
    return { kind: "address", value };
  }
  if (kind === "tab" && EXPLORER_TABS.includes(value)) return { kind: "tab", value };
  return null;
}

export function buildHashRoute(kind, value) {
  return `#/${kind}/${encodeURIComponent(String(value))}`;
}

/**
 * Batch 83: shareable deep link for the current drawer/tab route.
 * Only http(s) origins are honoured; anything else falls back to a
 * bare hash route so a share link can never smuggle a scheme.
 */
export function buildShareUrl(origin, pathname, hashRoute) {
  const route = String(hashRoute || "");
  if (!/^#\/(block|tx|address|tab)\//.test(route)) return null;
  const base = String(origin || "");
  if (!/^https?:\/\/[^\s/]+$/.test(base)) return route;
  const path = String(pathname || "/").startsWith("/") ? String(pathname) : "/";
  return `${base}${path}${route}`;
}

/** Batch 83: client pagination window over an already-fetched list. */
export function pageWindow(items, shown, pageSize) {
  const list = Array.isArray(items) ? items : [];
  const size = Math.max(1, Number(pageSize) || 1);
  const count = Math.min(list.length, Math.max(size, Number(shown) || size));
  return { visible: list.slice(0, count), shown: count, total: list.length, hasMore: count < list.length };
}

/** Batch 83: validator table filter (address substring / status). */
export function filterValidators(validators, query) {
  const list = Array.isArray(validators) ? validators : [];
  const q = String(query || "").trim().toLowerCase();
  if (!q) return list;
  return list.filter((v) =>
    [v?.address, v?.status, v?.jailed ? "jailed" : "active"]
      .filter(Boolean)
      .some((field) => String(field).toLowerCase().includes(q))
  );
}

/**
 * Community airdrop bucket status from the node /supply payload.
 * The 2M allocation and the 6+24-month vesting schedule are
 * protocol constants; every live figure stays null (unknown) when
 * the API has not provided it — never a fabricated zero presented
 * as chain state.
 */
export function airdropStatusFromSupply(supply) {
  const field = (name) =>
    supply && supply[name] !== undefined && supply[name] !== null ? String(supply[name]) : null;
  const genesisTs = Number(supply?.genesis_timestamp);
  return {
    allocationNusa: COMMUNITY_AIRDROP_NUSA,
    cliffMonths: Number(supply?.vesting_cliff_months) || AIRDROP_VESTING_CLIFF_MONTHS,
    releaseMonths: Number(supply?.vesting_release_months) || AIRDROP_VESTING_RELEASE_MONTHS,
    hasLiveData: Boolean(supply),
    allocation: field("community_airdrop_allocation"),
    balance: field("community_airdrop_balance"),
    vested: field("community_airdrop_vested"),
    released: field("community_airdrop_released"),
    unlocked: field("community_airdrop_unlocked"),
    locked: field("community_airdrop_locked"),
    genesisTimestamp: Number.isFinite(genesisTs) && genesisTs > 0 ? genesisTs : null,
  };
}

/**
 * Honest airdrop eligibility verdict. There is no eligibility
 * backend yet and the Founder has not decided criteria, snapshot,
 * or per-person amounts, so the only truthful verdicts are
 * "invalid address" and "not yet determinable" — with whatever
 * on-chain facts the lookup actually returned. This function must
 * never return an eligible/amount promise.
 */
export function airdropEligibilityVerdict(address, lookup = null) {
  const parsed = detectSearchType(address);
  if (parsed.type !== "address" || parsed.value.startsWith("system:")) {
    return {
      status: "invalid-address",
      eligible: null,
      message:
        "Format alamat tidak valid. Gunakan alamat nusa1… (atau 0x… 40 hex) milikmu sendiri — jangan pernah masukkan seed phrase/private key ke halaman mana pun.",
    };
  }
  const facts = [];
  if (lookup?.balance !== undefined && lookup?.balance !== null) {
    facts.push(`saldo on-chain saat dicek: ${formatNusaUnits(lookup.balance, NUSA_DECIMALS, 4)} ZRAX`);
  }
  if (Number.isFinite(lookup?.historyCount)) {
    facts.push(`${lookup.historyCount} aktivitas tercatat di indexer`);
  }
  return {
    status: "not-yet-determinable",
    eligible: null,
    message:
      "Kelayakan belum dapat ditentukan: kriteria, snapshot, dan jumlah per orang belum diputuskan Founder, dan backend eligibility belum ada. " +
      "Hasil ini bukan janji alokasi." +
      (facts.length ? ` Fakta on-chain yang terbaca — ${facts.join("; ")}.` : " Data on-chain alamat ini belum terbaca (API/indexer tidak terjangkau atau alamat belum punya aktivitas)."),
  };
}

// =====================================================================
// Browser Runtime Controller (guarded so Node tests can import pure helpers)
// =====================================================================

if (typeof window !== "undefined" && typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);

  const DEFAULT_API_BASE = window.location.protocol === "file:" ? "http://127.0.0.1:8090" : "";
  const DEFAULT_RPC_BASE =
    window.location.protocol === "file:" ||
    window.location.hostname === "127.0.0.1" ||
    window.location.hostname === "localhost"
      ? "http://127.0.0.1:8545"
      : "";

  const state = {
    apiBase: DEFAULT_API_BASE,
    rpcBase: DEFAULT_RPC_BASE,
    activeTab: "overview",
    blocksLimit: 20,
    txFilter: "all",
    txShown: 60,
    validatorQuery: "",
    blocks: [],
    drawerGeneration: 0,
    endpointGeneration: 0,
    airdropGeneration: 0,
    recentTxs: [],
    supply: null,
    ubiPool: null,
    validators: null,
    lastStatus: null,
    recentSearches: [],
    drawerCopyValue: "",
    isRefreshing: false,
  };

  function safeStorageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function safeStorageSet(key, val) {
    try {
      window.localStorage.setItem(key, val);
    } catch {
      // Ignore storage quota/private mode errors
    }
  }

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null) continue;
      if (k === "className") node.className = v;
      else if (k === "textContent") node.textContent = v;
      else if (k.startsWith("data-")) node.setAttribute(k, String(v));
      else if (k === "onClick" && typeof v === "function") node.addEventListener("click", v);
      else if (k === "title") node.title = String(v);
      else node.setAttribute(k, String(v));
    }
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  let toastTimer = null;
  function showToast(msg) {
    const t = $("toast");
    if (!t) return;
    t.textContent = msg;
    t.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 2200);
  }

  async function copyText(text, triggerBtn = null) {
    const str = String(text ?? "");
    if (!str) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(str);
      } else {
        const ta = document.createElement("textarea");
        ta.value = str;
        ta.setAttribute("readonly", "");
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      if (triggerBtn) {
        const prev = triggerBtn.textContent;
        triggerBtn.textContent = "Copied!";
        setTimeout(() => {
          triggerBtn.textContent = prev;
        }, 1400);
      }
      showToast(`Copied: ${truncateHash(str, 14, 8)}`);
    } catch {
      showToast("Copy unavailable in this browser context.");
    }
  }

  async function fetchJsonStrict(url, timeoutMs = 6000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { signal: ctrl.signal });
      const text = await resp.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        // Non-JSON error body
      }
      if (!resp.ok) {
        const msg = json?.error || json?.message || `HTTP ${resp.status}`;
        const err = new Error(msg);
        err.status = resp.status;
        throw err;
      }
      return json;
    } finally {
      clearTimeout(timer);
    }
  }

  async function fetchWithRpcFallback(apiPath, rpcPath) {
    try {
      return await fetchJsonStrict(`${state.apiBase}${apiPath}`);
    } catch (err) {
      if (state.rpcBase && state.rpcBase !== state.apiBase && rpcPath) {
        return await fetchJsonStrict(`${state.rpcBase}${rpcPath}`);
      }
      throw err;
    }
  }

  // ---- Endpoint Resolution ----
  function initEndpoints() {
    const params = new URLSearchParams(window.location.search);
    const origin = window.location.origin;

    const queryApi = sanitizeApiBase(params.get("api"), origin, false);
    const savedApi = sanitizeApiBase(safeStorageGet(STORAGE_KEYS.apiBase), origin, true);
    state.apiBase = queryApi !== null ? queryApi : savedApi !== null ? savedApi : DEFAULT_API_BASE;

    const queryRpc = sanitizeApiBase(params.get("rpc"), origin, false);
    const savedRpc = sanitizeApiBase(safeStorageGet(STORAGE_KEYS.rpcBase), origin, true);
    state.rpcBase = queryRpc !== null ? queryRpc : savedRpc !== null ? savedRpc : DEFAULT_RPC_BASE;

    updateEndpointFooter();
  }

  function updateEndpointFooter() {
    const f = $("footerEndpointDisplay");
    if (!f) return;
    const apiLabel = state.apiBase || "same-origin (/api)";
    const rpcLabel = state.rpcBase ? ` · RPC fallback: ${state.rpcBase}` : "";
    f.textContent = `API: ${apiLabel}${rpcLabel}`;
  }

  // ---- Recent Searches ----
  function loadRecentSearches() {
    try {
      const raw = safeStorageGet(STORAGE_KEYS.recent);
      const parsed = raw ? JSON.parse(raw) : [];
      if (Array.isArray(parsed)) {
        state.recentSearches = parsed.filter((s) => typeof s === "string").slice(0, 6);
      }
    } catch {
      state.recentSearches = [];
    }
    renderRecentSearches();
  }

  function pushRecentSearch(query) {
    const clean = String(query || "").trim();
    if (!clean) return;
    state.recentSearches = [clean, ...state.recentSearches.filter((x) => x !== clean)].slice(0, 6);
    safeStorageSet(STORAGE_KEYS.recent, JSON.stringify(state.recentSearches));
    renderRecentSearches();
  }

  function renderRecentSearches() {
    const wrap = $("recentSearches");
    const chips = $("recentChips");
    if (!wrap || !chips) return;
    clearNode(chips);
    if (state.recentSearches.length === 0) {
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    for (const q of state.recentSearches) {
      chips.appendChild(
        el("button", {
          type: "button",
          className: "recent-chip",
          textContent: truncateHash(q, 12, 6),
          title: q,
          onClick: () => runUniversalSearch(q),
        })
      );
    }
  }

  // ---- Tab Navigation ----
  let suppressHashRoute = false;
  function setHashRoute(route) {
    if (window.location.hash === route) return;
    suppressHashRoute = true;
    window.location.hash = route;
    // hashchange fires async; release on the next tick.
    setTimeout(() => {
      suppressHashRoute = false;
    }, 0);
  }

  function switchTab(tabName, updateHash = true) {
    if (!EXPLORER_TABS.includes(tabName)) tabName = "overview";
    state.activeTab = tabName;
    if (updateHash) setHashRoute(buildHashRoute("tab", tabName));
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.dataset.panel !== tabName);
    });
  }

  // ---- Badge & Pill Factories ----
  function makePill(text, variant = "chrome") {
    return el("span", { className: `pill pill-${variant}`, textContent: text });
  }

  function makeAddressLink(addr, head = 10, tail = 6) {
    const s = String(addr || "").trim();
    if (!s) return el("span", { className: "muted-label", textContent: "—" });
    return el("button", {
      type: "button",
      className: "clickable-link mono",
      textContent: truncateHash(s, head, tail),
      title: s,
      onClick: () => openAddressDrawer(s),
    });
  }

  function makeBlockLink(height) {
    return el("button", {
      type: "button",
      className: "clickable-link mono",
      textContent: `#${height}`,
      onClick: () => openBlockDrawer(height),
    });
  }

  function makeTxLink(hash, isModuleOp = false) {
    const h = String(hash || "").trim();
    if (!h) return el("span", { className: "muted-label", textContent: "—" });
    return el("button", {
      type: "button",
      className: "clickable-link mono",
      textContent: truncateHash(h, 10, 6),
      title: h,
      onClick: () => (isModuleOp ? openModuleOpDrawer(h) : openTxDrawer(h)),
    });
  }

  function makeAgeSpan(tsSec) {
    return el("span", {
      className: "live-age mono",
      "data-ts": String(tsSec ?? 0),
      textContent: formatRelativeAge(tsSec),
      title: formatTimestampUtc(tsSec),
    });
  }

  // ---- Fresh Block Details & Aggregated Recent Txs ----
  async function getBlockDetail(height) {
    const key = String(height);
    // Heights are not immutable across reorgs or endpoint changes.
    return fetchJsonStrict(`${state.apiBase}/api/blocks/${key}/txs`);
  }

  async function aggregateRecentTransactions(blocks) {
    if (!Array.isArray(blocks) || blocks.length === 0) {
      return [];
    }
    // Prioritize blocks with tx_count > 0 plus top 6 recent blocks so module_ops are also captured.
    const candidates = [];
    const seen = new Set();
    for (const b of blocks) {
      if (Number(b.tx_count || 0) > 0 && !seen.has(b.height)) {
        seen.add(b.height);
        candidates.push(b);
      }
    }
    for (const b of blocks.slice(0, 8)) {
      if (!seen.has(b.height)) {
        seen.add(b.height);
        candidates.push(b);
      }
    }
    const toFetch = candidates.slice(0, 12);
    const details = await Promise.all(
      toFetch.map(async (b) => {
        const d = await getBlockDetail(b.height).catch(() => null);
        return d && Number(d.height) === Number(b.height) && d.hash === b.hash ? d : null;
      })
    );

    const items = [];
    for (const d of details) {
      if (!d) continue;
      const height = Number(d.height);
      const ts = Number(d.timestamp || 0);
      if (Array.isArray(d.txs)) {
        for (const tx of d.txs) {
          items.push({
            kind: "tx",
            id: tx.hash,
            hash: tx.hash,
            height,
            ts,
            from: tx.from,
            to: tx.to,
            amount: tx.amount,
            fee: tx.fee,
            sequence: tx.sequence,
            status: honestTxStatus(tx.status),
            raw: tx,
          });
        }
      }
      if (Array.isArray(d.module_ops)) {
        for (const op of d.module_ops) {
          items.push({
            kind: "module_op",
            id: op.op_id || `${height}:${op.path}:${op.signer}`,
            hash: op.op_id || op.path,
            path: op.path,
            signer: op.signer,
            from: op.signer,
            to: op.path,
            height,
            ts,
            amount: "0",
            fee: "0",
            status: op.success === false ? "failed" : op.success === true ? "success" : "tidak diketahui",
            raw: op,
          });
        }
      }
    }
    items.sort((a, b) => b.height - a.height);
    return items;
  }

  // ---- Rendering KPIs, Chart & Feeds ----
  function setNetworkStatus(mode, labelText) {
    const badge = $("networkBadge");
    const label = $("networkBadgeLabel");
    if (!badge || !label) return;
    badge.classList.remove("is-connecting", "is-offline");
    if (mode === "connecting") badge.classList.add("is-connecting");
    else if (mode === "offline") badge.classList.add("is-offline");
    label.textContent = labelText;
  }

  function renderKpis() {
    const metrics = computeNetworkMetrics(state.blocks);
    const tip = state.lastStatus;
    const height = tip?.tip_height ?? metrics.tipHeight;

    const kpiHeight = $("kpiHeight");
    kpiHeight.classList.remove("skeleton");
    kpiHeight.textContent = height !== null && height !== undefined ? `#${Number(height).toLocaleString("en-US")}` : "#—";

    $("kpiBlockTime").textContent =
      metrics.avgBlockTimeSec !== null ? `${metrics.avgBlockTimeSec.toFixed(1)}s` : "—";

    const tipAgeEl = $("kpiTipAge");
    if (tip?.tip_ts) {
      tipAgeEl.setAttribute("data-ts", String(tip.tip_ts));
      tipAgeEl.textContent = formatRelativeAge(tip.tip_ts);
    }

    const kpiTps = $("kpiTps");
    kpiTps.classList.remove("skeleton");
    kpiTps.textContent = metrics.avgBlockTimeSec !== null ? `${metrics.tps.toFixed(2)} TPS` : "—";
    $("kpiTxTotal").textContent = state.blocks.length > 0 ? metrics.windowTxCount.toLocaleString("en-US") : "—";
    $("kpiLatestBlockTx").textContent = state.blocks.length > 0 ? `${metrics.latestBlockTxCount} tx` : "—";

    // Supply & Halving KPI
    const sup = state.supply;
    const kpiSupply = $("kpiSupply");
    kpiSupply.classList.remove("skeleton");

    const curHeightNum = Number(height || 0);
    const epoch = Math.floor(Math.max(0, curHeightNum - 1) / HALVING_INTERVAL);
    const nextHalvingHeight = (epoch + 1) * HALVING_INTERVAL;
    const blocksUntilHalving = Math.max(0, nextHalvingHeight - curHeightNum);
    $("kpiHalvingCountdown").textContent = `${blocksUntilHalving.toLocaleString("en-US")} blks`;

    if (sup) {
      const circNusa = formatNusaUnits(sup.circulating_supply || "0", NUSA_DECIMALS, 0);
      kpiSupply.textContent = `${circNusa} / 19M ZRAX`;

      const mintedBig = BigInt(sup.total_minted || "0");
      const maxBig = BigInt(MAX_SUPPLY_NUSA) * NUSA_UNIT;
      const pctBps = maxBig > 0n ? Number((mintedBig * 10000n) / maxBig) / 100 : 0;
      const pctClamped = Math.min(100, Math.max(0, pctBps));
      $("kpiMintedPct").textContent = `${pctClamped.toFixed(2)}%`;
      $("supplyProgressBar").style.width = `${pctClamped}%`;
      $("kpiBurned").textContent = `${formatNusaUnits(sup.total_burned || "0", NUSA_DECIMALS, 2)} ZRAX`;
    } else {
      kpiSupply.textContent = "Connect RPC for supply";
      $("kpiMintedPct").textContent = "N/A";
      $("kpiBurned").textContent = "—";
    }

    // UBI Pool & Validators KPI
    const kpiUbi = $("kpiUbiBalance");
    kpiUbi.classList.remove("skeleton");
    const ubi = state.ubiPool;
    if (ubi) {
      kpiUbi.textContent = `${formatNusaUnits(ubi.pool_balance || "0", NUSA_DECIMALS, 2)} ZRAX`;
      $("kpiUbiClaims").textContent = ubi.can_fund_claims !== undefined && ubi.can_fund_claims !== null ? String(ubi.can_fund_claims) : "—";
    } else if (sup?.ubi_pool_balance !== undefined) {
      kpiUbi.textContent = `${formatNusaUnits(sup.ubi_pool_balance, NUSA_DECIMALS, 2)} ZRAX`;
      $("kpiUbiClaims").textContent = UNKNOWN_LABEL;
    } else {
      kpiUbi.textContent = "RPC Offline";
      $("kpiUbiClaims").textContent = "—";
    }

    const val = state.validators;
    if (val && Array.isArray(val.active_validators)) {
      $("kpiValidatorCount").textContent = `${val.active_validators.length} Active`;
    } else if (val && val.enabled === false) {
      $("kpiValidatorCount").textContent = "Single-Node";
    } else {
      $("kpiValidatorCount").textContent = "— Active";
    }

    $("heroSyncMeta").textContent = tip
      ? `Tip #${tip.tip_height} · ${truncateHash(tip.tip_hash, 10, 6)}`
      : "Node disconnected";
  }

  function renderActivityChart() {
    const svg = $("activityChart");
    const tooltip = $("chartTooltip");
    if (!svg) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    const series = buildActivityChartSeries(state.blocks, 18);
    if (series.length === 0) {
      const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
      txt.setAttribute("x", "380");
      txt.setAttribute("y", "88");
      txt.setAttribute("text-anchor", "middle");
      txt.setAttribute("class", "chart-axis-text");
      txt.textContent = "Waiting for block telemetry…";
      svg.appendChild(txt);
      return;
    }

    const maxTx = Math.max(1, ...series.map((p) => p.txCount));
    const totalTx = series.reduce((acc, p) => acc + p.txCount, 0);
    $("chartPeakTx").textContent = `${Math.max(...series.map((p) => p.txCount))} tx`;
    $("chartAvgTx").textContent = `${(totalTx / series.length).toFixed(1)} tx/blk`;

    const svgNS = "http://www.w3.org/2000/svg";
    const W = 760;
    const H = 170;
    const padL = 34;
    const padR = 12;
    const padT = 14;
    const padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    // Gradient definition
    const defs = document.createElementNS(svgNS, "defs");
    const grad = document.createElementNS(svgNS, "linearGradient");
    grad.setAttribute("id", "barRoseGrad");
    grad.setAttribute("x1", "0");
    grad.setAttribute("y1", "0");
    grad.setAttribute("x2", "0");
    grad.setAttribute("y2", "1");
    const s1 = document.createElementNS(svgNS, "stop");
    s1.setAttribute("offset", "0%");
    s1.setAttribute("stop-color", "#F4A6C1");
    const s2 = document.createElementNS(svgNS, "stop");
    s2.setAttribute("offset", "100%");
    s2.setAttribute("stop-color", "rgba(214, 183, 122, 0.35)");
    grad.appendChild(s1);
    grad.appendChild(s2);
    defs.appendChild(grad);
    svg.appendChild(defs);

    // 3 horizontal gridlines
    for (let i = 0; i <= 2; i++) {
      const y = padT + (plotH * i) / 2;
      const line = document.createElementNS(svgNS, "line");
      line.setAttribute("x1", String(padL));
      line.setAttribute("x2", String(W - padR));
      line.setAttribute("y1", String(y));
      line.setAttribute("y2", String(y));
      line.setAttribute("class", "chart-grid-line");
      svg.appendChild(line);

      const labelVal = Math.round(maxTx * (1 - i / 2));
      const lbl = document.createElementNS(svgNS, "text");
      lbl.setAttribute("x", String(padL - 6));
      lbl.setAttribute("y", String(y + 3));
      lbl.setAttribute("text-anchor", "end");
      lbl.setAttribute("class", "chart-axis-text");
      lbl.textContent = String(labelVal);
      svg.appendChild(lbl);
    }

    const slotW = plotW / series.length;
    const barW = Math.max(8, Math.min(28, slotW * 0.62));

    series.forEach((pt, idx) => {
      const barH = pt.txCount > 0 ? Math.max(8, (pt.txCount / maxTx) * plotH) : 4;
      const x = padL + idx * slotW + (slotW - barW) / 2;
      const y = padT + plotH - barH;

      const rect = document.createElementNS(svgNS, "rect");
      rect.setAttribute("x", x.toFixed(1));
      rect.setAttribute("y", y.toFixed(1));
      rect.setAttribute("width", barW.toFixed(1));
      rect.setAttribute("height", barH.toFixed(1));
      rect.setAttribute("rx", "4");
      rect.setAttribute("fill", pt.txCount > 0 ? "url(#barRoseGrad)" : "rgba(228, 228, 231, 0.14)");
      rect.setAttribute("opacity", pt.txCount > 0 ? "0.9" : "0.6");
      rect.setAttribute("class", "chart-bar");

      rect.addEventListener("mouseenter", () => {
        if (!tooltip) return;
        tooltip.textContent = `Block #${pt.height} · ${pt.txCount} tx · ${formatRelativeAge(pt.ts)}`;
        tooltip.classList.remove("hidden");
      });
      rect.addEventListener("mouseleave", () => {
        if (tooltip) tooltip.classList.add("hidden");
      });
      rect.addEventListener("click", () => openBlockDrawer(pt.height));
      svg.appendChild(rect);

      // X-axis labels every few bars to avoid crowding
      const step = series.length > 10 ? 3 : 2;
      if (idx % step === 0 || idx === series.length - 1) {
        const xl = document.createElementNS(svgNS, "text");
        xl.setAttribute("x", (x + barW / 2).toFixed(1));
        xl.setAttribute("y", String(H - 6));
        xl.setAttribute("text-anchor", "middle");
        xl.setAttribute("class", "chart-axis-text");
        xl.textContent = `#${pt.height}`;
        svg.appendChild(xl);
      }
    });
  }

  function renderOverviewFeeds() {
    const blocksEl = $("overviewBlocksList");
    const txsEl = $("overviewTxsList");
    clearNode(blocksEl);
    clearNode(txsEl);

    if (state.blocks.length === 0) {
      blocksEl.appendChild(el("div", { className: "table-empty", textContent: "No blocks available yet." }));
    } else {
      for (const b of state.blocks.slice(0, 8)) {
        const proposer = resolveProposerLabel(b);
        const reward = formatWholeNusaNumber(computeBlockRewardNusa(b.height));
        const item = el("div", { className: "feed-item" }, [
          el("div", { className: "feed-main" }, [
            el("div", { className: "block-box", textContent: "BK" }),
            el("div", { className: "feed-info" }, [
              el("div", { className: "feed-primary-row" }, [
                makeBlockLink(b.height),
                makeAgeSpan(b.ts),
                makePill(`${b.tx_count ?? 0} txns`, "chrome"),
              ]),
              el("div", { className: "feed-secondary-row" }, [
                el("span", { textContent: "Proposer:" }),
                proposer
                  ? makeAddressLink(proposer, 9, 5)
                  : el("span", { className: "mono", textContent: UNKNOWN_LABEL }),
                proposer
                  ? el("button", {
                      type: "button",
                      className: "copy-mini",
                      textContent: "Copy",
                      onClick: (e) => copyText(proposer, e.currentTarget),
                    })
                  : null,
              ]),
            ]),
          ]),
          el("div", { className: "feed-right" }, [
            el("span", { className: "feed-amount mono", title: "Reward terjadwal (halving schedule), bukan reward aktual on-chain", textContent: `${reward} ZRAX` }),
            el("span", { className: "feed-meta mono", textContent: truncateHash(b.hash, 8, 5) }),
          ]),
        ]);
        blocksEl.appendChild(item);
      }
    }

    if (state.recentTxs.length === 0) {
      txsEl.appendChild(
        el("div", {
          className: "table-empty",
          textContent: "No recent transactions or module ops found in latest blocks.",
        })
      );
    } else {
      for (const tx of state.recentTxs.slice(0, 8)) {
        const badge = classifyTxBadge(tx);
        const isOp = tx.kind === "module_op";
        const txStatus = honestTxStatus(tx.status);
        const amountLabel = isOp
          ? "Module Call"
          : tx.amount !== undefined && tx.amount !== null ? `${formatNusaUnits(tx.amount, NUSA_DECIMALS, 4)} ZRAX` : UNKNOWN_LABEL;

        const item = el("div", { className: "feed-item" }, [
          el("div", { className: "feed-main" }, [
            el("div", { className: "tx-box", textContent: isOp ? "OP" : "TX" }),
            el("div", { className: "feed-info" }, [
              el("div", { className: "feed-primary-row" }, [
                makeTxLink(tx.hash, isOp),
                makePill(badge.label, badge.variant),
              ]),
              el("div", { className: "feed-secondary-row" }, [
                tx.from ? makeAddressLink(tx.from, 8, 4) : el("span", { textContent: UNKNOWN_LABEL }),
                el("span", { textContent: "→" }),
                tx.to && (String(tx.to).startsWith("nusa1") || String(tx.to).startsWith("system:"))
                  ? makeAddressLink(tx.to, 8, 4)
                  : el("span", { className: "mono", textContent: truncateHash(tx.to || "—", 14, 4) }),
              ]),
            ]),
          ]),
          el("div", { className: "feed-right" }, [
            el("span", { className: "feed-amount mono", textContent: amountLabel }),
            makePill(txStatus, txStatus === "failed" ? "danger" : txStatus === "success" ? "emerald" : "chrome"),
          ]),
        ]);
        txsEl.appendChild(item);
      }
    }
  }

  function renderBlocksTable() {
    const tbody = $("blocksTableBody");
    clearNode(tbody);
    if (state.blocks.length === 0) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "6", className: "table-empty", textContent: "No blocks loaded." })));
      return;
    }
    for (const b of state.blocks) {
      const proposer = resolveProposerLabel(b);
      const reward = formatWholeNusaNumber(computeBlockRewardNusa(b.height));
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, makeBlockLink(b.height)),
          el("td", {}, makeAgeSpan(b.ts)),
          el("td", {}, [
            el("button", {
              type: "button",
              className: "clickable-link mono",
              textContent: truncateHash(b.hash, 12, 8),
              title: b.hash,
              onClick: () => openBlockDrawer(b.height),
            }),
          ]),
          el("td", {}, proposer ? makeAddressLink(proposer, 10, 6) : el("span", { className: "mono", textContent: UNKNOWN_LABEL })),
          el("td", {}, makePill(String(b.tx_count ?? 0), Number(b.tx_count) > 0 ? "rose" : "chrome")),
          el("td", { className: "mono", title: "Reward terjadwal (halving schedule), bukan reward aktual on-chain", textContent: `${reward} ZRAX` }),
        ])
      );
    }
  }

  function renderTransactionsTable() {
    const tbody = $("txsTableBody");
    clearNode(tbody);
    const filtered = state.recentTxs.filter((tx) => {
      if (state.txFilter === "all") return true;
      return classifyTxBadge(tx).filterKey === state.txFilter;
    });
    if (filtered.length === 0) {
      tbody.appendChild(
        el("tr", {}, el("td", { colspan: "6", className: "table-empty", textContent: "No matching transactions in latest blocks." }))
      );
      return;
    }
    const txPage = pageWindow(filtered, state.txShown, 60);
    for (const tx of txPage.visible) {
      const badge = classifyTxBadge(tx);
      const isOp = tx.kind === "module_op";
      const txStatus = honestTxStatus(tx.status);
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, makeTxLink(tx.hash, isOp)),
          el("td", {}, makePill(badge.label, badge.variant)),
          el("td", {}, makeBlockLink(tx.height)),
          el("td", {}, [
            el("div", { className: "feed-secondary-row" }, [
              tx.from ? makeAddressLink(tx.from, 9, 5) : el("span", { textContent: UNKNOWN_LABEL }),
              el("span", { textContent: "→" }),
              tx.to && (String(tx.to).startsWith("nusa1") || String(tx.to).startsWith("system:"))
                ? makeAddressLink(tx.to, 9, 5)
                : el("span", { className: "mono", textContent: truncateHash(tx.to || "—", 16, 4) }),
            ]),
          ]),
          el("td", {
            className: "mono",
            textContent: isOp ? "Module Op" : tx.amount !== undefined && tx.amount !== null ? `${formatNusaUnits(tx.amount, NUSA_DECIMALS, 4)} ZRAX` : UNKNOWN_LABEL,
          }),
          el("td", {}, makePill(txStatus, txStatus === "failed" ? "danger" : txStatus === "success" ? "emerald" : "chrome")),
        ])
      );
    }
    if (txPage.hasMore) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "6", className: "table-empty" }, [
        el("button", {
          type: "button",
          className: "btn-ghost-sm",
          textContent: `Show more (${txPage.shown} of ${txPage.total})`,
          onClick: () => { state.txShown += 60; renderTransactionsTable(); },
        }),
      ])));
    }
  }

  function renderValidatorsTab() {
    const val = state.validators;
    const notice = $("singleNodeNotice");
    const tbody = $("validatorsTableBody");
    clearNode(tbody);

    if (!val) {
      $("valActiveCount").textContent = "—";
      $("valTotalWeight").textContent = "—";
      $("valQuorumWeight").textContent = "—";
      $("valEpochPeers").textContent = "—";
      $("valMinStakeBadge").textContent = "Min Stake: —";
      notice.textContent = "Connect to the Explorer Backend or L1 Node RPC to inspect consensus validators.";
      notice.classList.remove("hidden");
      tbody.appendChild(el("tr", {}, el("td", { colspan: "5", className: "table-empty", textContent: "Validator telemetry unavailable." })));
      return;
    }

    if (val.enabled === false) {
      $("valActiveCount").textContent = UNKNOWN_LABEL;
      $("valTotalWeight").textContent = UNKNOWN_LABEL;
      $("valQuorumWeight").textContent = UNKNOWN_LABEL;
      $("valEpochPeers").textContent =
        val.epoch !== undefined && val.peers_connected !== undefined
          ? `Epoch ${val.epoch} · ${val.peers_connected} peers`
          : UNKNOWN_LABEL;
      $("valMinStakeBadge").textContent = "Single-Node Mode";
      notice.textContent = val.note || "Node running in single-node dev/local mode without multi-validator P2P quorum.";
      notice.classList.remove("hidden");
      tbody.appendChild(el("tr", {}, el("td", { colspan: "5", className: "table-empty", textContent: "Multi-validator set inactive in single-node mode." })));
      return;
    }

    notice.classList.add("hidden");
    const active = Array.isArray(val.active_validators) ? val.active_validators : [];
    const suspended = new Set(Array.isArray(val.suspended_validators) ? val.suspended_validators : []);
    const allConfigured = Array.isArray(val.validators) ? val.validators : active;
    const weights = val.validator_weights || {};
    const totalWeightBig = BigInt(val.total_weight || "0");

    $("valActiveCount").textContent = `${active.length} / ${allConfigured.length}`;
    $("valTotalWeight").textContent = `${formatNusaUnits(totalWeightBig, NUSA_DECIMALS, 2)} ZRAX`;
    $("valQuorumWeight").textContent = `${formatNusaUnits(val.quorum_threshold_weight || "0", NUSA_DECIMALS, 2)} ZRAX`;
    $("valEpochPeers").textContent = val.epoch !== undefined && val.peers_connected !== undefined ? `Epoch ${val.epoch} · ${val.peers_connected} peers` : UNKNOWN_LABEL;
    $("valMinStakeBadge").textContent = `Min Stake: ${formatNusaUnits(val.min_validator_stake || "0", NUSA_DECIMALS, 0)} ZRAX`;

    const union = Array.from(new Set([...active, ...allConfigured, ...suspended]));
    union.sort((a, b) => {
      const wa = BigInt(weights[a] || "0");
      const wb = BigInt(weights[b] || "0");
      return wb > wa ? 1 : wb < wa ? -1 : a.localeCompare(b);
    });

    const visibleUnion = filterValidators(
      union.map((addr) => ({
        address: addr,
        status: suspended.has(addr) ? "suspended" : active.includes(addr) ? "active" : "standby",
      })),
      state.validatorQuery
    ).map((v) => v.address);
    if (visibleUnion.length === 0) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "5", className: "table-empty", textContent: "No validators match the filter." })));
    }
    visibleUnion.forEach((addr) => {
      const idx = union.indexOf(addr);
      const wBig = BigInt(weights[addr] || "0");
      // Unknown total weight => unknown share; never invent equal weights.
      const pct = totalWeightBig > 0n ? Number((wBig * 10000n) / totalWeightBig) / 100 : null;
      const isSusp = suspended.has(addr);
      const isActive = active.includes(addr) && !isSusp;

      const track = el("div", { className: "power-track" }, el("div", { className: "power-fill" }));
      track.firstChild.style.width = `${pct === null ? 0 : Math.min(100, pct)}%`;

      tbody.appendChild(
        el("tr", {}, [
          el("td", { className: "mono", textContent: String(idx + 1) }),
          el("td", {}, [
            makeAddressLink(addr, 12, 8),
            " ",
            el("button", {
              type: "button",
              className: "copy-mini",
              textContent: "Copy",
              onClick: (e) => copyText(addr, e.currentTarget),
            }),
          ]),
          el("td", {
            className: "mono",
            textContent: weights[addr] !== undefined ? `${formatNusaUnits(wBig, NUSA_DECIMALS, 2)} ZRAX` : UNKNOWN_LABEL,
          }),
          el("td", {}, el("div", { className: "power-bar-cell" }, [
            track,
            el("span", { className: "mono", textContent: pct === null ? UNKNOWN_LABEL : `${pct.toFixed(1)}%` }),
          ])),
          el("td", {}, makePill(isSusp ? "Suspended" : isActive ? "Active" : "Standby", isSusp ? "amber" : isActive ? "emerald" : "chrome")),
        ])
      );
    });
  }

  function renderAllocationList() {
    const list = $("allocationList");
    if (!list) return;
    clearNode(list);
    for (const row of TOKEN_ALLOCATION) {
      const pct = ((row.amountNusa / MAX_SUPPLY_NUSA) * 100).toFixed(2).replace(/\.?0+$/, "");
      list.appendChild(
        el("div", { className: "metric-row" }, [
          el("dt", { textContent: row.label }),
          el("dd", {
            className: "mono",
            textContent: `${row.amountNusa.toLocaleString("en-US")} ZRAX · ${pct}%`,
          }),
        ])
      );
    }
    list.appendChild(
      el("div", { className: "metric-row metric-row-total" }, [
        el("dt", { textContent: "Hard cap" }),
        el("dd", {
          className: "mono",
          textContent: `${MAX_SUPPLY_NUSA.toLocaleString("en-US")} ZRAX · 100%`,
        }),
      ])
    );
  }

  function renderTokenomicsTab() {
    const sup = state.supply;
    const ubi = state.ubiPool;
    const tipHeight = Number(sup?.tip_height ?? state.lastStatus?.tip_height ?? 0);

    if (sup) {
      const defl = Boolean(sup.deflation_active);
      const deflBadge = $("tokDeflationBadge");
      deflBadge.textContent = defl ? "Deflation Active (50% Burn)" : "Pre-Deflation (70/30)";
      deflBadge.className = `pill ${defl ? "pill-rose" : "pill-emerald"}`;

      $("tokTotalMinted").textContent = `${formatNusaUnits(sup.total_minted || "0", NUSA_DECIMALS, 4)} ZRAX`;
      $("tokTotalBurned").textContent = `${formatNusaUnits(sup.total_burned || "0", NUSA_DECIMALS, 4)} ZRAX`;
      $("tokTotalSupply").textContent = `${formatNusaUnits(sup.total_supply || "0", NUSA_DECIMALS, 4)} ZRAX`;
      $("tokCirculating").textContent = `${formatNusaUnits(sup.circulating_supply || "0", NUSA_DECIMALS, 4)} ZRAX`;
      $("tokCurrentReward").textContent = sup.current_block_reward_nusa !== undefined && sup.current_block_reward_nusa !== null
        ? `${sup.current_block_reward_nusa} ZRAX / blk`
        : `${computeBlockRewardNusa(tipHeight + 1)} ZRAX / blk (terjadwal)`;
      $("tokFeeMode").textContent = defl
        ? "50% Burn · 30% UBI Pool · 20% Validator"
        : "70% Validator · 30% UBI Pool";

      const devBal = BigInt(sup.dev_fund_balance || "0");
      const devUnl = BigInt(sup.dev_fund_unlocked || "0");
      const devLock = BigInt(sup.dev_fund_locked || "0");
      const devPct = devBal > 0n ? Number((devUnl * 10000n) / devBal) / 100 : 0;
      $("devVestingBar").style.width = `${Math.min(100, devPct)}%`;
      $("tokDevUnlocked").textContent = `${formatNusaUnits(devUnl, NUSA_DECIMALS, 2)} ZRAX`;
      $("tokDevLocked").textContent = `${formatNusaUnits(devLock, NUSA_DECIMALS, 2)} ZRAX`;
      $("tokDevBalance").textContent = `${formatNusaUnits(devBal, NUSA_DECIMALS, 2)} ZRAX`;

      const bucket = (prefix, unlockedRaw, lockedRaw, balanceRaw) => {
        const unl = BigInt(unlockedRaw || "0");
        const bal = BigInt(balanceRaw || "0");
        const pct = bal > 0n ? Number((unl * 10000n) / bal) / 100 : 0;
        const barEl = $(`${prefix}VestingBar`);
        if (barEl) barEl.style.width = `${Math.min(100, Math.max(0, pct))}%`;
        $(`tok${prefix}Unlocked`).textContent = `${formatNusaUnits(unl, NUSA_DECIMALS, 2)} ZRAX`;
        $(`tok${prefix}Locked`).textContent = `${formatNusaUnits(BigInt(lockedRaw || "0"), NUSA_DECIMALS, 2)} ZRAX`;
        $(`tok${prefix}Balance`).textContent = `${formatNusaUnits(bal, NUSA_DECIMALS, 2)} ZRAX`;
      };
      bucket("Founder", sup.founder_unlocked, sup.founder_locked, sup.founder_balance);
      bucket(
        "Community",
        sup.community_airdrop_unlocked,
        sup.community_airdrop_locked,
        sup.community_airdrop_balance
      );
    }
    renderAllocationList();

    if (ubi) {
      $("tokUbiBalance").textContent = `${formatNusaUnits(ubi.pool_balance || "0", NUSA_DECIMALS, 2)} ZRAX`;
      $("tokUbiDaily").textContent = formatUbiClaim(ubi);
      $("tokUbiVerified").textContent = ubi.verified_accounts !== undefined && ubi.verified_accounts !== null ? String(ubi.verified_accounts) : "—";
      $("tokUbiDistributed").textContent = `${formatNusaUnits(ubi.total_distributed || "0", NUSA_DECIMALS, 2)} ZRAX`;
    } else {
      $("tokUbiBalance").textContent = sup?.ubi_pool_balance !== undefined ? `${formatNusaUnits(sup.ubi_pool_balance, NUSA_DECIMALS, 2)} ZRAX` : UNKNOWN_LABEL;
      $("tokUbiDaily").textContent = UNKNOWN_LABEL;
      $("tokUbiVerified").textContent = UNKNOWN_LABEL;
      $("tokUbiDistributed").textContent = UNKNOWN_LABEL;
    }

    const activeEpoch = Math.floor(Math.max(0, tipHeight) / HALVING_INTERVAL);
    $("tokCurrentEpochPill").textContent = sup || state.lastStatus ? `Epoch ${activeEpoch}` : "Epoch —";

    const schedBody = $("halvingScheduleBody");
    clearNode(schedBody);
    for (const row of buildHalvingSchedule(tipHeight + 1)) {
      const tr = el("tr", { className: row.status === "active" ? "is-active-epoch" : "" }, [
        el("td", { className: "mono", textContent: `Epoch ${row.epoch}` }),
        el("td", {
          className: "mono",
          textContent: `${row.startBlock.toLocaleString("en-US")} – ${row.endBlock.toLocaleString("en-US")}`,
        }),
        el("td", { className: "mono", textContent: `${row.reward} ZRAX` }),
        el("td", { className: "mono", textContent: `${row.validatorShare.toFixed(4).replace(/\.?0+$/, "")} ZRAX` }),
        el("td", { className: "mono", textContent: `${row.ubiShare.toFixed(4).replace(/\.?0+$/, "")} ZRAX` }),
        el(
          "td",
          {},
          makePill(
            row.status === "active" ? "Current Epoch" : row.status === "completed" ? "Completed" : "Scheduled",
            row.status === "active" ? "rose" : row.status === "completed" ? "emerald" : "chrome"
          )
        ),
      ]);
      schedBody.appendChild(tr);
    }
  }

  // ---- Community Airdrop Campaign (batch 82) ----
  // Live bucket figures come from /supply (community_airdrop_*).
  // Eligibility has no backend yet: the checker validates the
  // address, reads whatever on-chain facts the API returns, and
  // says plainly that eligibility is not yet determinable. No
  // claim button, no per-person amount, no promise.
  function renderAirdropTab() {
    const status = airdropStatusFromSupply(state.supply);
    const fmt = (raw) =>
      raw === null ? UNKNOWN_LABEL : `${formatNusaUnits(raw, NUSA_DECIMALS, 2)} ZRAX`;
    const setText = (id, text) => {
      const node = $(id);
      if (node) node.textContent = text;
    };
    setText("airdropAllocation", `${status.allocationNusa.toLocaleString("en-US")} ZRAX`);
    setText("airdropBalance", fmt(status.balance));
    setText("airdropVested", fmt(status.vested));
    setText("airdropReleased", fmt(status.released));
    setText("airdropUnlocked", fmt(status.unlocked));
    setText("airdropLocked", fmt(status.locked));
    setText(
      "airdropGenesis",
      status.genesisTimestamp ? formatTimestampUtc(status.genesisTimestamp) : UNKNOWN_LABEL
    );
    setText(
      "airdropLiveNote",
      status.hasLiveData
        ? "Angka bucket di atas dibaca live dari API node (/supply)."
        : "API node belum terjangkau — angka live bucket belum diketahui, yang ditampilkan hanya alokasi & jadwal vesting protokol."
    );
    const bar = $("airdropVestingBar");
    if (bar) {
      let pct = 0;
      if (status.vested !== null && status.allocation !== null && BigInt(status.allocation) > 0n) {
        pct = Number((BigInt(status.vested) * 10000n) / BigInt(status.allocation)) / 100;
      }
      bar.style.width = `${Math.min(100, Math.max(0, pct))}%`;
    }
    // Overview strip mirrors the same honest figures.
    setText("kpiAirdropLocked", fmt(status.locked));
    setText("kpiAirdropReleased", fmt(status.released));
  }

  async function checkAirdropAddress(rawAddress) {
    const resultBox = $("airdropCheckResult");
    const requestId = ++state.airdropGeneration;
    const address = String(rawAddress ?? "").trim();
    const preliminary = airdropEligibilityVerdict(address, null);
    if (preliminary.status === "invalid-address") {
      resultBox.textContent = preliminary.message;
      resultBox.classList.remove("hidden");
      return;
    }
    resultBox.textContent = "Membaca data on-chain alamat…";
    resultBox.classList.remove("hidden");
    const enc = encodeURIComponent(address);
    const [acct, historyResp] = await Promise.all([
      fetchJsonStrict(`${state.apiBase}/api/address/${enc}`).catch(() => null),
      fetchJsonStrict(`${state.apiBase}/api/address/${enc}/history`).catch(() => null),
    ]);
    if (requestId !== state.airdropGeneration) return;
    const lookup = {
      balance: acct?.balance ?? historyResp?.balance ?? null,
      historyCount: Array.isArray(historyResp?.history) ? historyResp.history.length : undefined,
    };
    resultBox.textContent = airdropEligibilityVerdict(address, lookup).message;
  }

  // ---- Interactive Detail Drawer ----
  function openDrawer(kindLabel, pillVariant, titleText, copyValue = "") {
    const requestId = ++state.drawerGeneration;
    $("drawerKindPill").className = `pill pill-${pillVariant}`;
    $("drawerKindPill").textContent = kindLabel;
    $("drawerTitle").textContent = titleText;
    state.drawerCopyValue = copyValue || titleText;
    $("drawerCopyBtn").textContent = "Copy";
    $("drawerCopyBtn").classList.toggle("hidden", !state.drawerCopyValue);
    clearNode($("drawerBody"));
    $("drawerBody").appendChild(el("div", { className: "skeleton-row" }));
    $("drawerBackdrop").classList.remove("hidden");
    $("detailDrawer").classList.remove("hidden");
    return requestId;
  }

  function closeDrawer() {
    state.drawerGeneration++;
    $("drawerBackdrop").classList.add("hidden");
    $("detailDrawer").classList.add("hidden");
    setHashRoute(buildHashRoute("tab", state.activeTab));
  }

  function kvRow(key, valueNode) {
    return [
      el("div", { className: "kv-key", textContent: key }),
      el("div", { className: "kv-val" }, valueNode),
    ];
  }

  async function openBlockDrawer(height) {
    setHashRoute(buildHashRoute("block", height));
    const requestId = openDrawer("Block", "rose", `Block #${height}`, String(height));
    const body = $("drawerBody");
    try {
      const data = await getBlockDetail(height);
      if (requestId !== state.drawerGeneration) return;
      const summaryBlock = state.blocks.find((b) => Number(b.height) === Number(height) && b.hash === data.hash);
      const proposer = data.proposer || resolveProposerLabel({ height, ...summaryBlock });
      const stateRoot = data.state_root || (summaryBlock?.hash === data.hash ? summaryBlock.state_root : null) || null;
      const reward = computeBlockRewardNusa(height);

      clearNode(body);

      const kv = el("div", { className: "kv-grid" }, [
        ...kvRow("Height", el("span", { className: "mono", textContent: `#${data.height}` })),
        ...kvRow("Block Hash", el("span", { className: "mono", textContent: data.hash || "—" })),
        ...kvRow(
          "Parent Hash",
          Number(data.height) > 0
            ? el("button", {
                type: "button",
                className: "clickable-link mono",
                textContent: data.prev_hash || "—",
                onClick: () => openBlockDrawer(Number(data.height) - 1),
              })
            : el("span", { className: "mono", textContent: data.prev_hash || UNKNOWN_LABEL })
        ),
        ...kvRow("State Root", el("span", { className: "mono", textContent: stateRoot || UNKNOWN_LABEL })),
        ...kvRow(
          "Proposer",
          proposer ? makeAddressLink(proposer, 16, 10) : el("span", { className: "mono", textContent: UNKNOWN_LABEL })
        ),
        ...kvRow(
          "Timestamp",
          el("span", {
            className: "mono",
            textContent: `${formatTimestampUtc(data.timestamp)} (${formatRelativeAge(data.timestamp)})`,
          })
        ),
        ...kvRow(
          "Block Reward (terjadwal)",
          el("span", {
            className: "mono",
            textContent: `${reward} ZRAX terjadwal (98% Validator: ${(reward * 0.98).toFixed(2)} · 2% UBI Pool: ${(reward * 0.02).toFixed(2)}; jadwal halving, bukan reward aktual on-chain)`,
          })
        ),
      ]);
      body.appendChild(el("section", { className: "detail-section" }, [el("h3", { textContent: "Header Summary" }), kv]));

      // Native Txs section
      const txs = Array.isArray(data.txs) ? data.txs : [];
      const txSection = el("section", { className: "detail-section" }, [
        el("h3", { textContent: `Transactions (${txs.length})` }),
      ]);
      if (txs.length === 0) {
        txSection.appendChild(el("p", { className: "section-sub", textContent: "No native transactions in this block." }));
      } else {
        const tbody = el("tbody");
        for (const tx of txs) {
          tbody.appendChild(
            el("tr", {}, [
              el("td", {}, makeTxLink(tx.hash, false)),
              el("td", {}, makeAddressLink(tx.from, 8, 4)),
              el("td", {}, makeAddressLink(tx.to, 8, 4)),
              el("td", { className: "mono", textContent: `${formatNusaUnits(tx.amount, NUSA_DECIMALS, 4)} ZRAX` }),
              el("td", {}, makePill(honestTxStatus(tx.status), honestTxStatus(tx.status) === "failed" ? "danger" : honestTxStatus(tx.status) === "success" ? "emerald" : "chrome")),
            ])
          );
        }
        txSection.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el("table", { className: "data-table" }, [
              el("thead", {}, el("tr", {}, [
                el("th", { textContent: "Tx Hash" }),
                el("th", { textContent: "From" }),
                el("th", { textContent: "To" }),
                el("th", { textContent: "Amount" }),
                el("th", { textContent: "Status" }),
              ])),
              tbody,
            ])
          )
        );
      }
      body.appendChild(txSection);

      // Module Ops section
      const ops = Array.isArray(data.module_ops) ? data.module_ops : [];
      const opsSection = el("section", { className: "detail-section" }, [
        el("h3", { textContent: `Module Operations (${ops.length})` }),
      ]);
      if (ops.length === 0) {
        opsSection.appendChild(el("p", { className: "section-sub", textContent: "No L1 module operations in this block." }));
      } else {
        const tbody = el("tbody");
        for (const op of ops) {
          const badge = classifyTxBadge(op);
          const statusNode =
            op.success === true
              ? makePill("Success", "emerald")
              : op.success === false
                ? makePill("Failed", "danger")
                : makePill("tidak diketahui", "chrome");
          tbody.appendChild(
            el("tr", {}, [
              el("td", { className: "mono", textContent: truncateHash(op.op_id || "—", 10, 6) }),
              el("td", {}, makePill(badge.label, badge.variant)),
              el("td", { className: "mono", textContent: op.path || "—" }),
              el("td", {}, op.signer ? makeAddressLink(op.signer, 8, 4) : el("span", { textContent: "—" })),
              el("td", {}, statusNode),
            ])
          );
        }
        opsSection.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el("table", { className: "data-table" }, [
              el("thead", {}, el("tr", {}, [
                el("th", { textContent: "Op ID" }),
                el("th", { textContent: "Type" }),
                el("th", { textContent: "Route" }),
                el("th", { textContent: "Signer" }),
                el("th", { textContent: "Status" }),
              ])),
              tbody,
            ])
          )
        );
      }
      body.appendChild(opsSection);
    } catch (err) {
      if (requestId !== state.drawerGeneration) return;
      clearNode(body);
      body.appendChild(el("div", { className: "alert-banner", textContent: `Failed to load Block #${height}: ${err.message}` }));
    }
  }

  async function openTxDrawer(hash) {
    setHashRoute(buildHashRoute("tx", hash));
    const requestId = openDrawer("Transaction", "cyan", truncateHash(hash, 14, 10), hash);
    const body = $("drawerBody");
    try {
      const tx = await fetchJsonStrict(`${state.apiBase}/api/tx/${encodeURIComponent(hash)}`);
      if (requestId !== state.drawerGeneration) return;
      clearNode(body);
      const txStatus = honestTxStatus(tx.status);
      const deflation = Boolean(state.supply?.deflation_active);
      const split = computeFeeSplit(tx.fee || "0", deflation);

      const kv = el("div", { className: "kv-grid" }, [
        ...kvRow("Tx Hash", el("span", { className: "mono", textContent: tx.hash || hash })),
        ...kvRow("Status", makePill(txStatus, txStatus === "failed" ? "danger" : txStatus === "success" ? "emerald" : "chrome")),
        ...kvRow("Block Height", makeBlockLink(tx.height)),
        ...kvRow(
          "Timestamp",
          el("span", {
            className: "mono",
            textContent: `${formatTimestampUtc(tx.ts)} (${formatRelativeAge(tx.ts)})`,
          })
        ),
        ...kvRow("From", makeAddressLink(tx.from, 16, 10)),
        ...kvRow("To", makeAddressLink(tx.to, 16, 10)),
        ...kvRow(
          "Value",
          el("span", {
            className: "mono",
            textContent: `${formatNusaUnits(tx.amount || "0", NUSA_DECIMALS, 6)} ZRAX (${tx.amount || "0"} raw)`,
          })
        ),
        ...kvRow(
          "Gas Fee",
          el("span", {
            className: "mono",
            textContent: `${formatNusaUnits(tx.fee || "0", NUSA_DECIMALS, 8)} ZRAX (${tx.fee || "0"} raw)`,
          })
        ),
        ...kvRow("Sequence", el("span", { className: "mono", textContent: String(tx.sequence ?? 0) })),
      ]);
      body.appendChild(el("section", { className: "detail-section" }, [el("h3", { textContent: "Receipt Overview" }), kv]));

      const splitGrid = el("div", { className: "kv-grid" }, [
        ...kvRow(
          `Validator (${split.validatorPct}%)`,
          el("span", { className: "mono", textContent: `${formatNusaUnits(split.validator, NUSA_DECIMALS, 8)} ZRAX` })
        ),
        ...kvRow(
          `UBI Pool (${split.ubiPct}%)`,
          el("span", { className: "mono highlight-cyan", textContent: `${formatNusaUnits(split.ubi, NUSA_DECIMALS, 8)} ZRAX` })
        ),
        ...kvRow(
          `Permanent Burn (${split.burnedPct}%)`,
          el("span", { className: "mono highlight-rose", textContent: `${formatNusaUnits(split.burned, NUSA_DECIMALS, 8)} ZRAX` })
        ),
      ]);
      body.appendChild(
        el("section", { className: "detail-section" }, [
          el("h3", { textContent: "Tokenomics Gas Fee Breakdown" }),
          splitGrid,
        ])
      );

      body.appendChild(
        el("section", { className: "detail-section" }, [
          el("h3", { textContent: "Raw Transaction Payload" }),
          el("pre", { className: "raw-json mono", textContent: JSON.stringify(tx, null, 2) }),
        ])
      );
    } catch (err) {
      if (requestId !== state.drawerGeneration) return;
      // Fallback: check if this ID is a recent module op in memory
      const opMatch = state.recentTxs.find((x) => x.kind === "module_op" && x.hash === hash);
      if (opMatch) {
        renderModuleOpDetail(body, opMatch);
        return;
      }
      clearNode(body);
      body.appendChild(el("div", { className: "alert-banner", textContent: `Transaction not found: ${err.message}` }));
    }
  }

  function renderModuleOpDetail(body, opItem) {
    clearNode(body);
    const badge = classifyTxBadge(opItem);
    const kv = el("div", { className: "kv-grid" }, [
      ...kvRow("Operation ID", el("span", { className: "mono", textContent: opItem.hash || "—" })),
      ...kvRow("Type", makePill(badge.label, badge.variant)),
      ...kvRow("Module Route", el("span", { className: "mono", textContent: opItem.path || "—" })),
      ...kvRow("Block Height", makeBlockLink(opItem.height)),
      ...kvRow("Signer", opItem.from ? makeAddressLink(opItem.from, 16, 10) : el("span", { textContent: "—" })),
      ...kvRow(
        "Status",
        makePill(honestTxStatus(opItem.status), honestTxStatus(opItem.status) === "failed" ? "danger" : honestTxStatus(opItem.status) === "success" ? "emerald" : "chrome")
      ),
    ]);
    body.appendChild(el("section", { className: "detail-section" }, [el("h3", { textContent: "Module Operation Receipt" }), kv]));
    body.appendChild(
      el("section", { className: "detail-section" }, [
        el("h3", { textContent: "Raw Payload" }),
        el("pre", { className: "raw-json mono", textContent: JSON.stringify(opItem.raw || opItem, null, 2) }),
      ])
    );
  }

  function openModuleOpDrawer(opId) {
    openDrawer("Module Op", "violet", truncateHash(opId, 14, 10), opId);
    const body = $("drawerBody");
    const opItem = state.recentTxs.find((x) => x.kind === "module_op" && (x.hash === opId || x.id === opId));
    if (opItem) {
      renderModuleOpDetail(body, opItem);
    } else {
      clearNode(body);
      body.appendChild(el("div", { className: "alert-banner", textContent: "Module operation not in recent block cache." }));
    }
  }

  async function openAddressDrawer(addr) {
    setHashRoute(buildHashRoute("address", addr));
    const requestId = openDrawer("Address", "emerald", truncateHash(addr, 14, 10), addr);
    const body = $("drawerBody");
    try {
      const enc = encodeURIComponent(addr);
      const [acct, historyResp, nusdResp, usdcResp, wzraxResp, ubiResp] = await Promise.all([
        fetchJsonStrict(`${state.apiBase}/api/address/${enc}`),
        fetchJsonStrict(`${state.apiBase}/api/address/${enc}/history`).catch(() => null),
        fetchWithRpcFallback(`/api/token/balance/0xTOKEN_ZRAXD/${enc}`, `/token/balance/0xTOKEN_ZRAXD/${enc}`).catch(() => null),
        fetchWithRpcFallback(`/api/token/balance/0xTOKEN_USDC/${enc}`, `/token/balance/0xTOKEN_USDC/${enc}`).catch(() => null),
        fetchWithRpcFallback(`/api/token/balance/0xTOKEN_WZRAX/${enc}`, `/token/balance/0xTOKEN_WZRAX/${enc}`).catch(() => null),
        fetchWithRpcFallback(`/api/ubi/status/${enc}`, `/ubi/status/${enc}`).catch(() => null),
      ]);

      if (requestId !== state.drawerGeneration) return;
      clearNode(body);

      // Account Identity & Sequence
      const headerKv = el("div", { className: "kv-grid" }, [
        ...kvRow("Address", el("span", { className: "mono", textContent: acct.address || addr })),
        ...kvRow("Sequence (Nonce)", el("span", { className: "mono", textContent: acct.sequence !== undefined && acct.sequence !== null ? String(acct.sequence) : UNKNOWN_LABEL })),
        ...kvRow(
          "UBI Status",
          ubiResp?.verified
            ? makePill(`Verified (${ubiResp.provider || "registry"}) · ${ubiResp.claim_count ?? 0} claims`, "emerald")
            : makePill(ubiResp?.verified === false ? "Not Verified" : UNKNOWN_LABEL, "chrome")
        ),
      ]);
      body.appendChild(el("section", { className: "detail-section" }, [el("h3", { textContent: "Account Overview" }), headerKv]));

      // Multi-Asset Balance Cards
      const nusaBal = acct.balance !== undefined && acct.balance !== null ? formatNusaUnits(acct.balance, NUSA_DECIMALS, 4) : UNKNOWN_LABEL;
      const nusdBal = nusdResp && nusdResp.balance !== undefined ? formatNusaUnits(nusdResp.balance, 12, 4) : UNKNOWN_LABEL;
      const usdcBal = usdcResp && usdcResp.balance !== undefined ? formatNusaUnits(usdcResp.balance, 6, 2) : UNKNOWN_LABEL;
      const wzraxBal = wzraxResp && wzraxResp.balance !== undefined ? formatNusaUnits(wzraxResp.balance, 12, 4) : UNKNOWN_LABEL;

      const balancesGrid = el("div", { className: "balance-cards" }, [
        el("div", { className: "balance-tile" }, [
          el("div", { className: "balance-asset-row" }, [
            el("img", { className: "coin-badge token-logo", src: "assets/tokens/ZRAX.svg", alt: "", "aria-hidden": "true", title: "ZRAX" }),
            el("span", { textContent: "ZRAX Native" }),
          ]),
          el("strong", { className: "mono", textContent: `${nusaBal} ZRAX` }),
        ]),
        el("div", { className: "balance-tile" }, [
          el("div", { className: "balance-asset-row" }, [
            el("img", { className: "coin-badge token-logo", src: "assets/tokens/ZRAXD.svg", alt: "", "aria-hidden": "true", title: "ZRAXD" }),
            el("span", { textContent: "ZRAXD Stablecoin" }),
          ]),
          el("strong", { className: "mono", textContent: `${nusdBal} ZRAXD` }),
        ]),
        el("div", { className: "balance-tile" }, [
          el("div", { className: "balance-asset-row" }, [
            el("span", { className: "usdc-dot", textContent: "$" }),
            el("span", { textContent: "USDC Bridged" }),
          ]),
          el("strong", { className: "mono", textContent: `${usdcBal} USDC` }),
        ]),
        el("div", { className: "balance-tile" }, [
          el("div", { className: "balance-asset-row" }, [
            el("img", { className: "coin-badge token-logo", src: "assets/tokens/WZRAX.svg", alt: "", "aria-hidden": "true", title: "WZRAX" }),
            el("span", { textContent: "WZRAX Wrapped" }),
          ]),
          el("strong", { className: "mono", textContent: `${wzraxBal} WZRAX` }),
        ]),
      ]);
      body.appendChild(el("section", { className: "detail-section" }, [el("h3", { textContent: "Token Balances" }), balancesGrid]));

      // History Table
      const history = Array.isArray(historyResp?.history) ? historyResp.history : [];
      const histSection = el("section", { className: "detail-section" }, [
        el("h3", { textContent: Array.isArray(historyResp?.history) ? `Activity History (${history.length})` : "Activity History (unavailable)" }),
      ]);
      if (!Array.isArray(historyResp?.history)) {
        histSection.appendChild(el("p", { className: "section-sub", textContent: "Activity history unavailable. Please retry." }));
      } else if (history.length === 0) {
        histSection.appendChild(el("p", { className: "section-sub", textContent: "No transactions or module ops recorded for this address yet." }));
      } else {
        const tbody = el("tbody");
        let histShown = 40;
        const renderHistoryRows = () => {
          clearNode(tbody);
          const page = pageWindow(history, histShown, 40);
          for (const item of page.visible) {
          const isOp = item.kind === "module_op";
          const badge = classifyTxBadge(item);
          const dirVariant = item.direction === "in" ? "emerald" : item.direction === "out" ? "rose" : "chrome";
          tbody.appendChild(
            el("tr", {}, [
              el("td", {}, makeBlockLink(item.height)),
              el("td", {}, makePill(badge.label, badge.variant)),
              el("td", {}, makePill(item.direction || (isOp ? "signer" : "tx"), dirVariant)),
              el(
                "td",
                {},
                isOp
                  ? el("span", { className: "mono", textContent: item.path || "—" })
                  : item.hash
                    ? makeTxLink(item.hash, false)
                    : el("span", { textContent: "—" })
              ),
              el("td", {
                className: "mono",
                textContent: isOp
                  ? "Module Call"
                  : item.amount !== undefined && item.amount !== null ? `${formatNusaUnits(item.amount, NUSA_DECIMALS, 4)} ZRAX` : UNKNOWN_LABEL,
              }),
            ])
          );
        }
          if (page.hasMore) {
            tbody.appendChild(el("tr", {}, el("td", { colspan: "5", className: "table-empty" }, [
              el("button", {
                type: "button",
                className: "btn-ghost-sm",
                textContent: `Show more (${page.shown} of ${page.total})`,
                onClick: () => { histShown += 40; renderHistoryRows(); },
              }),
            ])));
          }
        };
        renderHistoryRows();
        histSection.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el("table", { className: "data-table" }, [
              el("thead", {}, el("tr", {}, [
                el("th", { textContent: "Block" }),
                el("th", { textContent: "Type" }),
                el("th", { textContent: "Dir" }),
                el("th", { textContent: "Tx / Path" }),
                el("th", { textContent: "Amount" }),
              ])),
              tbody,
            ])
          )
        );
      }
      body.appendChild(histSection);
    } catch (err) {
      if (requestId !== state.drawerGeneration) return;
      clearNode(body);
      body.appendChild(el("div", { className: "alert-banner", textContent: `Failed to load address ${addr}: ${err.message}` }));
    }
  }

  // ---- Search & Refresh Cycle ----
  function runUniversalSearch(rawInput) {
    const feedback = $("searchFeedback");
    const parsed = detectSearchType(rawInput);
    if (parsed.type === "invalid") {
      feedback.textContent = parsed.reason;
      feedback.classList.remove("hidden");
      return;
    }
    feedback.classList.add("hidden");
    pushRecentSearch(parsed.value);

    if (parsed.type === "block") openBlockDrawer(parsed.value);
    else if (parsed.type === "tx") openTxDrawer(parsed.value);
    else if (parsed.type === "address") openAddressDrawer(parsed.value);
  }

  async function refreshAll() {
    if (state.isRefreshing) return;
    state.isRefreshing = true;
    const requestId = state.endpointGeneration;
    const banner = $("connectionBanner");
    const bannerText = $("connectionBannerText");

    try {
      const [statusData, blocksData, supplyData, ubiData, valData] = await Promise.all([
        fetchJsonStrict(`${state.apiBase}/api/status`),
        fetchJsonStrict(`${state.apiBase}/api/blocks?limit=${state.blocksLimit}`),
        fetchWithRpcFallback("/api/supply", "/supply").catch(() => null),
        fetchWithRpcFallback("/api/ubi/pool", "/ubi/pool").catch(() => null),
        fetchWithRpcFallback("/api/validators", "/p2p/status").catch(() => null),
      ]);

      if (requestId !== state.endpointGeneration) return;
      if (!statusData || !Array.isArray(blocksData?.blocks)) throw new Error("Invalid explorer status or blocks response");
      const recentTxs = await aggregateRecentTransactions(blocksData.blocks);
      if (requestId !== state.endpointGeneration) return;
      state.lastStatus = statusData;
      state.blocks = Array.isArray(blocksData?.blocks) ? blocksData.blocks : [];
      state.supply = supplyData;
      state.ubiPool = ubiData;
      state.validators = valData;

      state.recentTxs = recentTxs;

      setNetworkStatus(
        statusData.stale ? "connecting" : "online",
        statusData.stale ? "Index incomplete / stale" :
        valData && valData.enabled === false ? "Terhubung · single-node" : "Terhubung ke node"
      );
      bannerText.textContent = statusData.stale ? "Indexer is behind or disconnected; displayed data may be stale." : "";
      banner.classList.toggle("hidden", !statusData.stale);

      renderKpis();
      renderActivityChart();
      renderOverviewFeeds();
      renderBlocksTable();
      renderTransactionsTable();
      renderValidatorsTab();
      renderTokenomicsTab();
      renderAirdropTab();
    } catch (err) {
      if (requestId !== state.endpointGeneration) return;
      setNetworkStatus("offline", "Offline");
      bannerText.textContent = `Cannot reach Explorer API (${state.apiBase || "same-origin"}): ${err.message}`;
      banner.classList.remove("hidden");
      renderKpis();
    } finally {
      state.isRefreshing = false;
      if (requestId !== state.endpointGeneration) refreshAll();
    }
  }

  // ---- Event Wiring ----
  const ecosystemModules = {
    tokens: "Token registry", nfts: "NFT collections", dex: "DEX pools",
    lending: "Lending pools", stablecoin: "Stablecoin", bridge: "Bridge",
    wasm: "WASM contracts", governance: "Governance", rollups: "L2 rollups", gamefi: "GameFi",
  };
  let moduleRequest = 0;
  function initEcosystem() {
    for (const [key, label] of Object.entries(ecosystemModules)) {
      $("ecosystemModules").appendChild(el("button", {
        type: "button", className: "btn-ghost-sm", textContent: label,
        onClick: async () => {
          const requestId = ++moduleRequest;
          const endpoint = state.endpointGeneration;
          $("ecosystemDataTitle").textContent = label;
          $("ecosystemData").textContent = "Loading public data…";
          try {
            const response = await fetch(`${state.apiBase}/api/modules/${key}`, {signal: AbortSignal.timeout(6000)});
            const raw = await response.text();
            const result = JSON.parse(raw);
            if (requestId !== moduleRequest || endpoint !== state.endpointGeneration) return;
            if (!response.ok || !result || result.error || result.success === false) throw new Error("Module data unavailable");
            // Preserve exact raw numeric values; JSON.parse/stringify could round u128 amounts.
            $("ecosystemData").textContent = raw;
          } catch {
            if (requestId !== moduleRequest || endpoint !== state.endpointGeneration) return;
            $("ecosystemData").textContent = "Module data unavailable. No values inferred.";
          }
        },
      }));
    }
  }

  function wireEvents() {
    $("brandHomeBtn").addEventListener("click", () => {
      switchTab("overview");
      window.scrollTo({ top: 0, behavior: "smooth" });
    });

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll("[data-jump-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchTab(btn.dataset.jumpTab);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });

    $("refreshBtn").addEventListener("click", () => refreshAll());
    $("kpiUbiPoolAddr").addEventListener("click", () => openAddressDrawer("system:ubi-pool"));
    $("inspectDevFundBtn").addEventListener("click", () => openAddressDrawer("system:dev-fund"));
    $("inspectUbiPoolBtn").addEventListener("click", () => openAddressDrawer("system:ubi-pool"));
    $("inspectFounderBtn")?.addEventListener("click", () => openAddressDrawer("system:founder-vesting"));
    $("inspectCommunityBtn")?.addEventListener("click", () =>
      openAddressDrawer("system:community-airdrop")
    );
    $("airdropCheckForm")?.addEventListener("submit", (e) => {
      e.preventDefault();
      checkAirdropAddress($("airdropAddressInput").value);
    });

    // Search form
    const searchInput = $("globalSearchInput");
    const clearSearchBtn = $("clearSearchBtn");
    searchInput.addEventListener("input", () => {
      clearSearchBtn.classList.toggle("hidden", !searchInput.value);
      $("searchFeedback").classList.add("hidden");
    });
    clearSearchBtn.addEventListener("click", () => {
      searchInput.value = "";
      clearSearchBtn.classList.add("hidden");
      $("searchFeedback").classList.add("hidden");
      searchInput.focus();
    });
    $("searchForm").addEventListener("submit", (e) => {
      e.preventDefault();
      runUniversalSearch(searchInput.value);
    });
    $("clearRecentBtn").addEventListener("click", () => {
      state.recentSearches = [];
      safeStorageSet(STORAGE_KEYS.recent, "[]");
      renderRecentSearches();
    });

    // Blocks limit & Tx filter pills
    $("blocksLimitSelect").addEventListener("change", (e) => {
      state.blocksLimit = Number(e.target.value) || 20;
      refreshAll();
    });

    document.querySelectorAll("[data-tx-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.txFilter = chip.dataset.txFilter || "all";
        state.txShown = 60;
        document.querySelectorAll("[data-tx-filter]").forEach((c) => {
          c.classList.toggle("is-active", c === chip);
        });
        renderTransactionsTable();
      });
    });

    // Drawer events
    $("closeDrawerBtn").addEventListener("click", closeDrawer);
    $("drawerBackdrop").addEventListener("click", closeDrawer);
    $("drawerCopyBtn").addEventListener("click", (e) => copyText(state.drawerCopyValue, e.currentTarget));
    $("drawerShareBtn")?.addEventListener("click", (e) => {
      const url = buildShareUrl(window.location.origin, window.location.pathname, window.location.hash);
      if (url) copyText(url, e.currentTarget);
    });
    $("validatorFilterInput")?.addEventListener("input", (e) => {
      state.validatorQuery = e.target.value;
      renderValidatorsTab();
    });

    // Settings Modal
    const openModal = () => {
      $("apiBaseInput").value = state.apiBase;
      $("rpcBaseInput").value = state.rpcBase;
      $("settingsError").classList.add("hidden");
      $("settingsModal").classList.remove("hidden");
    };
    const closeModal = () => $("settingsModal").classList.add("hidden");

    $("openSettingsBtn").addEventListener("click", openModal);
    $("bannerConfigBtn").addEventListener("click", openModal);
    $("closeSettingsBtn").addEventListener("click", closeModal);
    $("settingsModal").addEventListener("click", (e) => {
      if (e.target === $("settingsModal")) closeModal();
    });
    $("resetSettingsBtn").addEventListener("click", () => {
      state.endpointGeneration++;
      state.airdropGeneration++;
      $("ecosystemData").textContent = "Endpoint changed. Select a module to reload." ;
      closeDrawer();
      state.apiBase = DEFAULT_API_BASE;
      state.rpcBase = DEFAULT_RPC_BASE;
      safeStorageSet(STORAGE_KEYS.apiBase, DEFAULT_API_BASE);
      safeStorageSet(STORAGE_KEYS.rpcBase, DEFAULT_RPC_BASE);
      $("apiBaseInput").value = DEFAULT_API_BASE;
      $("rpcBaseInput").value = DEFAULT_RPC_BASE;
      updateEndpointFooter();
      closeModal();
      refreshAll();
    });
    $("settingsForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const errEl = $("settingsError");
      const origin = window.location.origin;
      const nextApi = sanitizeApiBase($("apiBaseInput").value, origin, true);
      const nextRpcRaw = $("rpcBaseInput").value.trim();
      const nextRpc = nextRpcRaw === "" ? "" : sanitizeApiBase(nextRpcRaw, origin, true);

      if (nextApi === null) {
        errEl.textContent = "Invalid Explorer API URL. Use empty (same-origin), /path, http://127.0.0.1:..., or https://...";
        errEl.classList.remove("hidden");
        return;
      }
      if (nextRpc === null) {
        errEl.textContent = "Invalid RPC fallback URL. Use empty, http://127.0.0.1:..., or https://...";
        errEl.classList.remove("hidden");
        return;
      }
      state.endpointGeneration++;
      state.airdropGeneration++;
      $("ecosystemData").textContent = "Endpoint changed. Select a module to reload." ;
      closeDrawer();
      state.apiBase = nextApi;
      state.rpcBase = nextRpc;
      safeStorageSet(STORAGE_KEYS.apiBase, nextApi);
      safeStorageSet(STORAGE_KEYS.rpcBase, nextRpc);
      updateEndpointFooter();
      closeModal();
      refreshAll();
    });

    // Global keyboard shortcuts ('/' to search, 'Escape' to close drawer/modal)
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeDrawer();
        closeModal();
        return;
      }
      if (
        e.key === "/" &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        document.activeElement?.tagName !== "INPUT" &&
        document.activeElement?.tagName !== "TEXTAREA"
      ) {
        e.preventDefault();
        searchInput.focus();
        searchInput.select();
      }
    });
  }

  function startTimers() {
    // 1-second relative age ticker without network calls
    setInterval(() => {
      const now = Math.floor(Date.now() / 1000);
      document.querySelectorAll(".live-age[data-ts]").forEach((node) => {
        const ts = Number(node.getAttribute("data-ts"));
        if (ts > 0) node.textContent = formatRelativeAge(ts, now);
      });
    }, 1000);

    // 6-second live chain poll (fallback; long-poll below
    // triggers an immediate refresh when the tip moves)
    setInterval(() => {
      refreshAll();
    }, 6000);

    startEventPoll();
  }

  // Batch 61: live tip stream. Primary transport is the
  // node's websocket (`/events/ws`, pushed tip events);
  // whenever it cannot connect or drops (older node, proxy
  // without upgrade support, 401 when RPC_API_KEY is set,
  // 503 session cap) one long-poll cycle against the batch-46
  // `/events/poll` runs as fallback before retrying the
  // socket with bounded backoff. The 6s interval poll above
  // remains the final safety net either way.
  async function startEventPoll() {
    const base = state.rpcBase || state.apiBase;
    if (!base) return;
    let since = null;
    let attempt = 0;

    const noteTip = (data) => {
      if (data && data.height !== null && data.height !== undefined) {
        const h = Number(data.height);
        if (Number.isFinite(h)) {
          if (since !== null && h > since) refreshAll();
          if (since === null || h > since) since = h;
        }
      }
    };

    const longPollOnce = async () => {
      const q = since === null ? "" : `?since=${since}`;
      const resp = await fetch(`${base}/events/poll${q}`, {
        signal: AbortSignal.timeout(30000),
      });
      if (!resp.ok) throw new Error(`events/poll ${resp.status}`);
      noteTip(await resp.json());
    };

    // Resolves true if the socket stayed up long enough to be
    // considered healthy (backoff resets), false otherwise.
    const wsSession = (wsUrl) =>
      new Promise((resolve) => {
        let socket;
        try {
          const sep = wsUrl.includes("?") ? "&" : "?";
          socket = new WebSocket(
            since === null ? wsUrl : `${wsUrl}${sep}since=${since}`,
          );
        } catch {
          resolve(false);
          return;
        }
        const openedAt = Date.now();
        let opened = false;
        // A socket stuck in CONNECTING (black-holed proxy)
        // must not stall the fallback loop forever.
        const connectTimer = setTimeout(() => {
          if (!opened) {
            try {
              socket.close();
            } catch {
              // already closing
            }
          }
        }, 10000);
        const done = () => {
          clearTimeout(connectTimer);
          resolve(opened && Date.now() - openedAt >= 5000);
        };
        socket.onopen = () => {
          opened = true;
        };
        socket.onmessage = (event) => {
          try {
            noteTip(JSON.parse(event.data));
          } catch {
            // Non-JSON frame: ignore, stream stays up.
          }
        };
        socket.onerror = () => {
          try {
            socket.close();
          } catch {
            // already closing
          }
        };
        socket.onclose = done;
      });

    for (;;) {
      const wsUrl = buildEventsWsUrl(base);
      if (wsUrl && typeof WebSocket !== "undefined") {
        const healthy = await wsSession(wsUrl);
        if (healthy) attempt = 0;
      }
      // Fallback: one long-poll cycle (also paces reconnects
      // so a dead socket cannot spin). Errors just back off.
      try {
        await longPollOnce();
      } catch (err) {
        // 6s interval poll is the safety net.
      }
      await new Promise((r) => setTimeout(r, nextReconnectDelayMs(attempt)));
      attempt += 1;
    }
  }

  function applyHashRoute() {
    if (suppressHashRoute) return;
    const route = parseHashRoute(window.location.hash);
    if (!route) return;
    if (route.kind === "tab") switchTab(route.value, false);
    else if (route.kind === "block") openBlockDrawer(route.value);
    else if (route.kind === "tx") openTxDrawer(route.value);
    else if (route.kind === "address") openAddressDrawer(route.value);
  }

  // Boot
  initEndpoints();
  loadRecentSearches();
  wireEvents();
  initEcosystem();
  renderTokenomicsTab();
  renderAirdropTab();
  window.addEventListener("hashchange", applyHashRoute);
  applyHashRoute();
  refreshAll();
  startTimers();
}
