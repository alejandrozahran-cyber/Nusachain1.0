// Nusa Chain Zero-Friction Web Wallet & dApp Portal Controller
// Strict DOM sanitation: uses textContent / createElement only (never innerHTML for data).

import {
  DEFAULT_CHAIN_ID,
  KEYSTORE_STORAGE_KEY,
  addressToBytes,
  buildSignedTx,
  createEncryptedWallet,
  decryptKeystore,
  formatDecimalUnits,
  importWalletFromMnemonic,
  importWalletFromSeedHex,
  parseDecimalUnits,
  signedModuleHeaders,
} from "./crypto.js";

const $ = (id) => document.getElementById(id);

const SETTINGS_STORAGE_KEY = "nusa_web_wallet_settings_v1";
const NONCE_STORAGE_KEY = "nusa_web_wallet_nonce_v1";
export const DEFAULT_RPC_URL = "https://rpc.zahran.live";
export const DEFAULT_UBI_URL = DEFAULT_RPC_URL;
export const MAINNET_NETWORK_ID = "nusa-mainnet-1";
export const MAINNET_CHAIN_ID = DEFAULT_CHAIN_ID;

export function isMainnetNetwork(chainId = DEFAULT_CHAIN_ID, networkName = MAINNET_NETWORK_ID) {
  const num = Number(chainId);
  const net = String(networkName || "").trim().toLowerCase();
  if (net && net !== MAINNET_NETWORK_ID && net !== "mainnet") return false;
  return num === MAINNET_CHAIN_ID;
}

const ASSETS = {
  NUSA: { symbol: "NUSA", decimals: 12, icon: "assets/nusa.svg" },
  NUSD: { symbol: "NUSD", decimals: 12, icon: "assets/nusd.svg", tokenAddr: "0xTOKEN_NUSD" },
  USDC: { symbol: "USDC", decimals: 6, icon: null, tokenAddr: "0xTOKEN_USDC" },
};

const PAIRS = {
  "NUSA-NUSD": { a: "NUSA", b: "NUSD", defaultFeeLabel: "0.30%" },
  "NUSA-USDC": { a: "NUSA", b: "USDC", defaultFeeLabel: "0.30%" },
  "NUSD-USDC": { a: "NUSD", b: "USDC", defaultFeeLabel: "0.05%" },
};

const state = {
  rpcUrl: DEFAULT_RPC_URL,
  ubiUrl: DEFAULT_UBI_URL,
  rpcApiKey: "",
  chainId: DEFAULT_CHAIN_ID,
  networkName: MAINNET_NETWORK_ID,
  keystore: null,
  unlocked: null, // { privateKey, publicKeyBytes, publicKeyHex, address, pqPubkeyHex, hybridAddress }
  balances: { NUSA: 0n, NUSD: 0n, USDC: 0n },
  sequence: 0,
  moduleNonce: loadNonce(),
  swapPair: "NUSA-NUSD",
  swapFlipped: false,
  poolsCache: {},
  lastQuote: null,
  modalMode: null,
  importMode: "json",
};

// ---------------------------------------------------------------- Endpoint & DOM Safety

function isPrivateLanHost(host) {
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  const m = /^172\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(host);
  if (m) {
    const oct2 = Number(m[1]);
    return oct2 >= 16 && oct2 <= 31;
  }
  return false;
}

export function sanitizeSafeOrigin(raw) {
  if (raw === null || raw === undefined) return null;
  const trimmed = String(raw).trim().replace(/\/+$/, "");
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
  const host = parsed.hostname.toLowerCase();
  if (host === "169.254.169.254" || host === "metadata.google.internal" || host.startsWith("169.254.")) {
    return null;
  }
  const cleanUrl = (parsed.origin + (parsed.pathname === "/" ? "" : parsed.pathname)).replace(/\/+$/, "");
  if (typeof location !== "undefined" && location.origin && location.origin !== "null" && parsed.origin === location.origin) {
    return cleanUrl;
  }
  if (host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1" || isPrivateLanHost(host)) {
    return cleanUrl;
  }
  if (parsed.protocol === "https:") {
    return cleanUrl;
  }
  return null;
}

function getBrowserStorage() {
  if (typeof window === "undefined" || typeof document === "undefined") return null;
  try {
    return window.localStorage || null;
  } catch {
    return null;
  }
}

function loadNonce() {
  try {
    const store = getBrowserStorage();
    const saved = store ? Number(store.getItem(NONCE_STORAGE_KEY) || "0") : 0;
    const floor = Math.floor(Date.now() / 1000) * 100;
    return Number.isFinite(saved) && saved > floor ? saved : floor;
  } catch {
    return Math.floor(Date.now() / 1000) * 100;
  }
}

function nextNonce() {
  state.moduleNonce += 1;
  try {
    localStorage.setItem(NONCE_STORAGE_KEY, String(state.moduleNonce));
  } catch {
    // ignore storage quota issues
  }
  return state.moduleNonce;
}

function showNotice(el, message, kind = "ok") {
  if (!el) return;
  el.textContent = String(message ?? "");
  el.classList.remove("hidden", "ok", "err");
  if (kind === "ok" || kind === "err") {
    el.classList.add(kind);
  }
}

function hideNotice(el) {
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
  el.classList.remove("ok", "err");
}

function shortAddr(addr) {
  const s = String(addr ?? "");
  return s.length > 20 ? `${s.slice(0, 10)}...${s.slice(-6)}` : s;
}

// Safely embed big integer JSON literals without JS Number precision loss
function jsonWithBigU128(obj, u128Keys = []) {
  let raw = JSON.stringify(obj);
  for (const key of u128Keys) {
    const pattern = new RegExp(`"${key}":"(\\d+)"`, "g");
    raw = raw.replace(pattern, `"${key}":$1`);
  }
  return raw;
}

// ---------------------------------------------------------------- Network Clients

async function rpcJsonRpc(method, params = []) {
  const headers = { "content-type": "application/json" };
  if (state.rpcApiKey) headers["x-api-key"] = state.rpcApiKey;
  const resp = await fetch(`${state.rpcUrl}/`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params }),
  });
  const body = await resp.json().catch(() => null);
  if (!resp.ok || !body) {
    throw new Error((body && (body.error?.message || body.error)) || `HTTP ${resp.status}`);
  }
  if (body.error) {
    throw new Error(body.error.message || JSON.stringify(body.error));
  }
  return body.result;
}

async function rpcGet(path) {
  const headers = {};
  if (state.rpcApiKey) headers["x-api-key"] = state.rpcApiKey;
  const resp = await fetch(`${state.rpcUrl}${path}`, { headers });
  const body = await resp.json().catch(() => null);
  if (!resp.ok) {
    throw new Error((body && body.error) || `HTTP ${resp.status}`);
  }
  return body;
}

async function signedPost(baseUrl, path, bodyString) {
  if (!state.unlocked) {
    throw new Error("Unlock your wallet first to sign this action");
  }
  const ts = Math.floor(Date.now() / 1000);
  const nonce = nextNonce();
  const signedHeaders = await signedModuleHeaders(
    state.unlocked,
    path,
    bodyString,
    nonce,
    ts,
    { chainId: state.chainId },
  );
  const headers = {
    "content-type": "application/json",
    ...signedHeaders,
  };
  if (state.rpcApiKey && baseUrl === state.rpcUrl) {
    headers["x-api-key"] = state.rpcApiKey;
  }
  const resp = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers,
    body: bodyString,
  });
  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    throw new Error((data && (data.error || data.message)) || `HTTP ${resp.status}`);
  }
  if (data && data.error) {
    throw new Error(typeof data.error === "string" ? data.error : JSON.stringify(data.error));
  }
  if (data && data.success === false && data.message) {
    throw new Error(data.message);
  }
  return data;
}

// ---------------------------------------------------------------- Settings & Keystore

function loadSavedSettings() {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      const rpc = sanitizeSafeOrigin(parsed.rpcUrl);
      const ubi = sanitizeSafeOrigin(parsed.ubiUrl);
      if (rpc) state.rpcUrl = rpc;
      if (ubi) state.ubiUrl = ubi;
    }
    const ksRaw = localStorage.getItem(KEYSTORE_STORAGE_KEY);
    if (ksRaw) {
      state.keystore = JSON.parse(ksRaw);
    }
  } catch {
    // ignore corrupt localStorage
  }
  $("rpcUrlInput").value = state.rpcUrl;
  $("ubiUrlInput").value = state.ubiUrl;
}

function updateNetworkUI() {
  const mainnet = isMainnetNetwork(state.chainId, state.networkName);
  const netLabelEl = $("networkLabel");
  if (netLabelEl) {
    netLabelEl.textContent = mainnet ? MAINNET_NETWORK_ID : (state.networkName || "testnet");
  }
  const chainBadgeEl = $("chainIdBadge");
  if (chainBadgeEl) {
    chainBadgeEl.textContent = String(state.chainId);
  }
  const faucetBtn = $("claimFaucetBtn");
  if (faucetBtn) {
    faucetBtn.classList.toggle("hidden", mainnet);
    faucetBtn.disabled = mainnet;
  }
}

function saveSettings() {
  try {
    localStorage.setItem(
      SETTINGS_STORAGE_KEY,
      JSON.stringify({ rpcUrl: state.rpcUrl, ubiUrl: state.ubiUrl }),
    );
  } catch {
    // ignore
  }
}

function updateWalletChrome() {
  const hasKs = Boolean(state.keystore);
  const unlocked = state.unlocked;

  if (unlocked) {
    $("copyAddrBtn").classList.remove("hidden");
    $("addrBadgeText").textContent = shortAddr(unlocked.address);
    $("walletToggleBtn").textContent = "Lock Wallet";
    $("walletGateTitle").textContent = `Wallet Active · ${shortAddr(unlocked.address)}`;
    $("walletGateDesc").textContent = `Signed locally in browser (${unlocked.address}).`;
    $("exportBackupBtn").classList.remove("hidden");
    $("refreshAllBtn").classList.remove("hidden");
    $("quickCreateBtn").textContent = "New Wallet";
    $("quickUnlockBtn").classList.add("hidden");
    if (unlocked.hybridAddress) {
      $("pqInfoBox").classList.remove("hidden");
      $("hybridAddressText").textContent = unlocked.hybridAddress;
    } else {
      $("pqInfoBox").classList.add("hidden");
    }
    if (!$("stakeValidatorAddr").value.trim()) {
      $("stakeValidatorAddr").value = unlocked.address;
    }
  } else {
    $("copyAddrBtn").classList.add("hidden");
    $("walletToggleBtn").textContent = hasKs ? "Unlock Wallet" : "Create / Unlock";
    $("walletGateTitle").textContent = hasKs
      ? `Keystore Locked (${shortAddr(state.keystore.address)})`
      : "Create or Unlock Non-Custodial Wallet";
    $("walletGateDesc").textContent = hasKs
      ? "Enter your password to decrypt Ed25519 signing keys into browser memory."
      : "Keys stay encrypted locally in your browser with PBKDF2 + AES-GCM. Private keys never leave your device.";
    $("exportBackupBtn").classList.toggle("hidden", !hasKs);
    $("refreshAllBtn").classList.add("hidden");
    $("quickUnlockBtn").classList.toggle("hidden", !hasKs);
    $("pqInfoBox").classList.add("hidden");
  }
}

// ---------------------------------------------------------------- Modal Handling

function openModal(mode) {
  state.modalMode = mode;
  hideNotice($("modalNotice"));
  $("modalWalletPane").classList.add("hidden");
  $("modalImportPane").classList.add("hidden");
  $("modalRpcPane").classList.add("hidden");

  if (mode === "create" || mode === "unlock") {
    $("modalTitle").textContent = mode === "create"
      ? "Create Encrypted Browser Wallet"
      : `Unlock ${shortAddr(state.keystore?.address || "")}`;
    $("walletPassword").value = "";
    $("pqKeyFieldWrap").classList.toggle("hidden", mode !== "create");
    $("modalDeleteKeystoreBtn").classList.toggle("hidden", mode === "create" || !state.keystore);
    $("modalConfirmWalletBtn").textContent = mode === "create" ? "Generate & Encrypt" : "Unlock";
    $("modalWalletPane").classList.remove("hidden");
  } else if (mode === "import") {
    $("modalTitle").textContent = "Import Wallet (JSON / Seed Phrase / Hex)";
    $("importPassword").value = "";
    setImportMode("json");
    $("modalImportPane").classList.remove("hidden");
  } else if (mode === "rpc") {
    $("modalTitle").textContent = "Configure Node & UBI Endpoints";
    $("rpcUrlInput").value = state.rpcUrl;
    $("ubiUrlInput").value = state.ubiUrl;
    $("modalRpcPane").classList.remove("hidden");
  }
  $("modalBackdrop").classList.remove("hidden");
}

function closeModal() {
  $("modalBackdrop").classList.add("hidden");
  state.modalMode = null;
}

async function handleWalletModalConfirm() {
  const pwd = $("walletPassword").value;
  try {
    if (state.modalMode === "create") {
      const pqHex = $("pqPubkeyInput").value.trim();
      const { keystore, keypair } = await createEncryptedWallet(pwd, pqHex ? { pqPubkeyHex: pqHex } : {});
      state.keystore = keystore;
      state.unlocked = keypair;
      localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(keystore));
      updateWalletChrome();
      closeModal();
      showNotice($("globalNotice"), `Wallet created & encrypted locally: ${keypair.address}`, "ok");
      await refreshAll();
    } else if (state.modalMode === "unlock") {
      if (!state.keystore) throw new Error("No local keystore saved");
      state.unlocked = await decryptKeystore(state.keystore, pwd);
      updateWalletChrome();
      closeModal();
      showNotice($("globalNotice"), `Wallet unlocked: ${state.unlocked.address}`, "ok");
      await refreshAll();
    }
  } catch (err) {
    showNotice($("modalNotice"), err.message || String(err), "err");
  } finally {
    $("walletPassword").value = "";
  }
}

function setImportMode(mode) {
  state.importMode = mode;
  hideNotice($("modalNotice"));
  $("importPaneJson").classList.toggle("hidden", mode !== "json");
  $("importPaneMnemonic").classList.toggle("hidden", mode !== "mnemonic");
  $("importPaneHex").classList.toggle("hidden", mode !== "hex");
  for (const btn of document.querySelectorAll("#importModeSelector .pair-pill")) {
    btn.classList.toggle("active", btn.dataset.importMode === mode);
  }
  $("importPasswordLabel").textContent = mode === "json"
    ? "Backup Password (or new password for v1 plaintext keyfile)"
    : "New Local Keystore Password (PBKDF2 + AES-GCM)";
}

async function handleImportConfirm() {
  const pwd = $("importPassword").value;
  try {
    if (state.importMode === "mnemonic") {
      const phrase = $("importMnemonicText").value.trim();
      const passphrase = $("importBip39Passphrase").value;
      const account = Number.parseInt($("importAccountIndex").value || "0", 10);
      const { keystore, keypair } = await importWalletFromMnemonic(phrase, pwd, { passphrase, account });
      state.keystore = keystore;
      state.unlocked = keypair;
      localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(keystore));
      $("importMnemonicText").value = "";
      $("importBip39Passphrase").value = "";
    } else if (state.importMode === "hex") {
      const hex = $("importRawHex").value.trim();
      const { keystore, keypair } = await importWalletFromSeedHex(hex, pwd);
      state.keystore = keystore;
      state.unlocked = keypair;
      localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(keystore));
      $("importRawHex").value = "";
    } else {
      const raw = $("importJsonText").value.trim();
      if (!raw) throw new Error("Select a backup JSON file or paste its content");
      if (/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
        const { keystore, keypair } = await importWalletFromSeedHex(raw, pwd);
        state.keystore = keystore;
        state.unlocked = keypair;
        localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(keystore));
      } else {
        const parsed = JSON.parse(raw);
        if (parsed.format === "nusa-web-keystore-v1") {
          const kp = await decryptKeystore(parsed, pwd);
          state.keystore = parsed;
          state.unlocked = kp;
          localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(parsed));
        } else if (parsed.private_key && /^(0x)?[0-9a-fA-F]{64}$/.test(parsed.private_key)) {
          const { keystore, keypair } = await importWalletFromSeedHex(parsed.private_key, pwd);
          state.keystore = keystore;
          state.unlocked = keypair;
          localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(keystore));
        } else {
          throw new Error("Recognized JSON formats: nusa-web-keystore-v1 or CLI v1 keyfile");
        }
      }
    }
    updateWalletChrome();
    closeModal();
    showNotice($("globalNotice"), `Imported & encrypted wallet ${state.unlocked.address}`, "ok");
    await refreshAll();
  } catch (err) {
    showNotice($("modalNotice"), err.message || String(err), "err");
  } finally {
    $("importPassword").value = "";
    $("importJsonText").value = "";
    $("importMnemonicText").value = "";
    $("importBip39Passphrase").value = "";
    $("importRawHex").value = "";
    if ($("importFileInput")) $("importFileInput").value = "";
  }
}

function exportBackupJson() {
  if (!state.keystore) return;
  const blob = new Blob([JSON.stringify(state.keystore, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `nusa-wallet-${state.keystore.address.slice(0, 12)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------- Live Data Refresh

async function refreshNodeStatus() {
  try {
    const [health, latest] = await Promise.all([
      rpcGet("/health").catch(() => null),
      rpcJsonRpc("nusa_getLatestBlock").catch(() => null),
    ]);
    if (health || latest) {
      $("rpcDot").className = "dot online";
      $("rpcStatusText").textContent = "Node Connected";
      $("blockHeight").textContent = latest && latest.height !== undefined ? String(latest.height) : "0";
    } else {
      throw new Error("offline");
    }
  } catch {
    $("rpcDot").className = "dot offline";
    $("rpcStatusText").textContent = "RPC Offline";
  }
}

async function refreshBalances() {
  if (!state.unlocked) {
    state.balances = { NUSA: 0n, NUSD: 0n, USDC: 0n };
    $("balNusa").textContent = "0";
    $("balNusaRaw").textContent = "0";
    $("balNusd").textContent = "0";
    $("balUsdc").textContent = "0";
    updateSwapSideUI();
    return;
  }
  const addr = state.unlocked.address;
  const [nusaStr, seqStr, nusdInfo, usdcInfo] = await Promise.all([
    rpcJsonRpc("nusa_getBalance", [addr]).catch(() => "0"),
    rpcJsonRpc("nusa_getSequence", [addr]).catch(() => "0"),
    rpcGet(`/token/balance/0xTOKEN_NUSD/${encodeURIComponent(addr)}`).catch(() => ({ balance: "0" })),
    rpcGet(`/token/balance/0xTOKEN_USDC/${encodeURIComponent(addr)}`).catch(() => ({ balance: "0" })),
  ]);

  const nusaRaw = BigInt(nusaStr || "0");
  const nusdRaw = BigInt(nusdInfo?.balance || "0");
  const usdcRaw = BigInt(usdcInfo?.balance || "0");
  state.balances = { NUSA: nusaRaw, NUSD: nusdRaw, USDC: usdcRaw };
  state.sequence = Number(seqStr || 0);

  $("balNusa").textContent = formatDecimalUnits(nusaRaw, 12);
  $("balNusaRaw").textContent = nusaRaw.toString();
  $("balNusd").textContent = formatDecimalUnits(nusdRaw, 12);
  $("balUsdc").textContent = formatDecimalUnits(usdcRaw, 6);
  updateSwapSideUI();
}

async function refreshUbiStatus() {
  try {
    const hdrs = state.rpcApiKey ? { "x-api-key": state.rpcApiKey } : {};
    const poolResp = await fetch(`${state.ubiUrl}/ubi/pool`, { headers: hdrs });
    const pool = await poolResp.json().catch(() => null);
    if (!poolResp.ok || !pool) throw new Error("offline");
    $("ubiStatusLabel").textContent = "Active (L1 On-Chain)";
    if (pool.pool_balance !== undefined) {
      $("ubiPoolBalance").textContent = `${formatDecimalUnits(String(pool.pool_balance), 12)} NUSA`;
    } else if (pool.pool_remaining !== undefined) {
      $("ubiPoolBalance").textContent = `${pool.pool_remaining} NUSA`;
    } else {
      $("ubiPoolBalance").textContent = "Ready";
    }
  } catch {
    $("ubiStatusLabel").textContent = `Service Offline (${state.ubiUrl})`;
    $("ubiPoolBalance").textContent = "-";
  }
}

async function refreshDexPools() {
  try {
    const list = await rpcGet("/dex/pools");
    const map = {};
    for (const p of list?.pools || []) {
      map[p.pool_id] = p;
    }
    state.poolsCache = map;
    updateSwapSideUI();
    await updateSwapQuote();
  } catch {
    // node offline or no pools yet
  }
}

async function refreshValidators() {
  const tbody = $("validatorTableBody");
  try {
    const status = await rpcGet("/p2p/status");
    const epoch = status.epoch !== undefined ? status.epoch : 0;
    $("epochInfoLabel").textContent = `Epoch ${epoch}`;

    const active = Array.isArray(status.active_validators)
      ? status.active_validators
      : Array.isArray(status.validators) ? status.validators : [];
    const suspendedSet = new Set(Array.isArray(status.suspended_validators) ? status.suspended_validators : []);
    const weights = status.validator_weights || {};
    const totalWeight = BigInt(status.total_weight || "0");

    const allAddrs = Array.from(new Set([...active, ...Object.keys(weights), ...suspendedSet]));
    tbody.textContent = "";

    if (allAddrs.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = status.note || "No active validator set (single-node dev mode).";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const valAddr of allAddrs) {
      const tr = document.createElement("tr");
      const tdAddr = document.createElement("td");
      tdAddr.className = "mono";
      tdAddr.textContent = shortAddr(valAddr);
      tdAddr.title = valAddr;

      const tdStake = document.createElement("td");
      tdStake.className = "mono";
      const wRaw = BigInt(weights[valAddr] || "0");
      tdStake.textContent = `${formatDecimalUnits(wRaw, 12, 2)} NUSA`;

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      const isSusp = suspendedSet.has(valAddr);
      badge.className = isSusp ? "badge badge-jailed" : "badge badge-active";
      badge.textContent = isSusp ? "Jailed / Suspended" : "Active";
      tdStatus.appendChild(badge);

      const tdShare = document.createElement("td");
      tdShare.className = "mono";
      if (totalWeight > 0n && !isSusp) {
        const pct = Number((wRaw * 10_000n) / totalWeight) / 100;
        tdShare.textContent = `${pct.toFixed(2)}% · ~100%`;
      } else {
        tdShare.textContent = isSusp ? "0.00% · Paused" : "Equal · ~100%";
      }

      tr.append(tdAddr, tdStake, tdStatus, tdShare);
      tbody.appendChild(tr);
    }
  } catch {
    tbody.textContent = "";
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "muted";
    td.textContent = "Connect to node RPC to inspect live validator set.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

async function refreshVault() {
  try {
    const stats = await rpcGet("/stablecoin/stats");
    $("vaultTotalSupply").textContent = `${formatDecimalUnits(stats.nusd_supply || "0", 12, 2)} NUSD`;
    $("vaultMarketPrice").textContent = `$${Number(stats.current_price || 1).toFixed(4)}`;
    $("vaultPegDev").textContent = stats.peg_deviation || "0.00%";
  } catch {
    // ignore
  }

  if (!state.unlocked) {
    renderVaultHealth(100, "No Debt", "-", "-");
    return;
  }

  try {
    const pos = await rpcGet(`/stablecoin/position/${encodeURIComponent(state.unlocked.address)}`);
    if (pos.error) {
      renderVaultHealth(100, "No Position", "0", "0 NUSD");
    } else {
      const dec = ASSETS[pos.collateral_asset]?.decimals ?? 12;
      const collText = `${formatDecimalUnits(pos.collateral_amount || "0", dec, 4)} ${pos.collateral_asset || "NUSA"}`;
      const debtText = `${formatDecimalUnits(pos.nusd_minted || "0", 12, 4)} NUSD`;
      const crNum = Number(pos.collateral_ratio || 100);
      renderVaultHealth(crNum, pos.health_status || "safe", collText, debtText);
    }
  } catch {
    renderVaultHealth(100, "No Position", "0", "0 NUSD");
  }
}

function renderVaultHealth(crPct, statusText, collText, debtText) {
  $("posCollateral").textContent = collText;
  $("posDebt").textContent = debtText;
  $("posCr").textContent = Number.isFinite(crPct) ? `${crPct.toFixed(2)}%` : "-";
  $("posHealthValue").textContent = Number.isFinite(crPct) ? `${crPct.toFixed(1)}%` : "-";
  const pct = Math.max(0, Math.min(100, (crPct / 220) * 100));
  $("posHealthFill").style.width = `${pct.toFixed(1)}%`;

  const badge = $("posStatusBadge");
  badge.className = "badge";
  const st = String(statusText).toLowerCase();
  if (st === "liquidatable") {
    badge.classList.add("badge-jailed");
  } else if (st === "warning") {
    badge.classList.add("badge-warn");
  } else {
    badge.classList.add("badge-active");
  }
  badge.textContent = statusText;
}

async function refreshAll() {
  await refreshNodeStatus();
  await Promise.all([
    refreshBalances(),
    refreshUbiStatus(),
    refreshDexPools(),
    refreshValidators(),
    refreshVault(),
  ]);
}

// ---------------------------------------------------------------- Swap Helpers

function swapLegSymbols() {
  const pair = PAIRS[state.swapPair];
  return state.swapFlipped ? { from: pair.b, to: pair.a } : { from: pair.a, to: pair.b };
}

function setCoinIcon(imgEl, usdcEl, symbol) {
  if (symbol === "USDC") {
    imgEl.classList.add("hidden");
    usdcEl.classList.remove("hidden");
  } else {
    usdcEl.classList.add("hidden");
    imgEl.classList.remove("hidden");
    imgEl.src = ASSETS[symbol].icon;
    imgEl.alt = symbol;
  }
}

function updateSwapSideUI() {
  const { from, to } = swapLegSymbols();
  $("swapFromSymbol").textContent = from;
  $("swapToSymbol").textContent = to;
  setCoinIcon($("swapFromIcon"), $("swapFromUsdc"), from);
  setCoinIcon($("swapToIcon"), $("swapToUsdc"), to);

  $("swapFromBalance").textContent = `Bal: ${formatDecimalUnits(state.balances[from] || 0n, ASSETS[from].decimals)}`;
  $("swapToBalance").textContent = `Bal: ${formatDecimalUnits(state.balances[to] || 0n, ASSETS[to].decimals)}`;

  const pool = state.poolsCache[state.swapPair];
  const pairMeta = PAIRS[state.swapPair];
  $("swapFeeLabel").textContent = `Pool fee: ${pairMeta.defaultFeeLabel}`;
  if (pool) {
    const resA = formatDecimalUnits(pool.reserve_a || "0", ASSETS[pool.token_a]?.decimals ?? 12, 2);
    const resB = formatDecimalUnits(pool.reserve_b || "0", ASSETS[pool.token_b]?.decimals ?? 12, 2);
    $("swapReservesLabel").textContent = `${resA} ${pool.token_a} / ${resB} ${pool.token_b}`;
  } else {
    $("swapReservesLabel").textContent = "Pool not seeded yet";
  }
}

async function updateSwapQuote() {
  const { from, to } = swapLegSymbols();
  const rawInput = $("swapAmountIn").value.trim();
  if (!rawInput) {
    $("swapAmountOut").value = "";
    $("swapImpactLabel").textContent = "-";
    $("swapMinOutLabel").textContent = "-";
    state.lastQuote = null;
    return;
  }
  try {
    const amountInUnits = parseDecimalUnits(rawInput, ASSETS[from].decimals);
    if (amountInUnits <= 0n) return;
    const quote = await rpcGet(
      `/dex/quote/${encodeURIComponent(state.swapPair)}/${encodeURIComponent(from)}/${amountInUnits.toString()}`,
    );
    const outUnits = BigInt(quote.amount_out || "0");
    state.lastQuote = { amountInUnits, outUnits, from, to };
    $("swapAmountOut").value = formatDecimalUnits(outUnits, ASSETS[to].decimals, 6);
    $("swapImpactLabel").textContent = quote.price_impact || "-";
    const slip = Number($("swapSlippage").value || "0.005");
    const minOut = (outUnits * BigInt(Math.round((1 - slip) * 10_000))) / 10_000n;
    $("swapMinOutLabel").textContent = `${formatDecimalUnits(minOut, ASSETS[to].decimals, 6)} ${to}`;
  } catch (err) {
    $("swapAmountOut").value = "0";
    $("swapImpactLabel").textContent = err.message;
    $("swapMinOutLabel").textContent = "-";
    state.lastQuote = null;
  }
}

// ---------------------------------------------------------------- Actions

async function onSendTx(e) {
  e.preventDefault();
  const notice = $("sendTxResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const to = $("sendTo").value.trim();
    addressToBytes(to);
    const amountUnits = parseDecimalUnits($("sendAmount").value.trim(), 12);
    const feeUnits = BigInt($("sendFee").value.trim() || "1");
    const memo = $("sendMemo").value;

    const seq = await rpcJsonRpc("nusa_getSequence", [state.unlocked.address]);
    const signed = await buildSignedTx(state.unlocked, {
      to,
      amount: amountUnits,
      fee: feeUnits,
      sequence: Number(seq || 0),
      memo,
      chainId: state.chainId,
    });
    const txHash = await rpcJsonRpc("nusa_sendRawTx", [signed.raw]);
    showNotice(notice, `Broadcasted NusaTxV1! Hash: ${txHash}`, "ok");
    await refreshBalances();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onClaimFaucet() {
  const notice = $("ubiFaucetResult");
  hideNotice(notice);
  try {
    if (isMainnetNetwork(state.chainId, state.networkName)) {
      throw new Error("Testnet Faucet is disabled on Mainnet (nusa-mainnet-1). Use Daily UBI Claim instead.");
    }
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const res = await rpcJsonRpc("nusa_faucet", [state.unlocked.address]);
    showNotice(
      notice,
      `Faucet credited ${formatDecimalUnits(res.amount || "0", 12)} NUSA! New balance: ${formatDecimalUnits(res.balance || "0", 12)} NUSA`,
      "ok",
    );
    await refreshBalances();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onClaimUbi() {
  const notice = $("ubiFaucetResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const humanId = $("ubiHumanId").value.trim() || state.unlocked.address;
    const ts = Math.floor(Date.now() / 1000);
    const nonce = nextNonce();
    const finalBody = JSON.stringify({
      address: state.unlocked.address,
      human_id: humanId,
      provider: "worldid",
      proof_id: humanId,
    });
    const finalHeaders = await signedModuleHeaders(
      state.unlocked,
      "/ubi/claim",
      finalBody,
      nonce,
      ts,
      { chainId: state.chainId },
    );
    const reqHeaders = { "content-type": "application/json", ...finalHeaders };
    if (state.rpcApiKey) reqHeaders["x-api-key"] = state.rpcApiKey;

    const resp = await fetch(`${state.ubiUrl}/ubi/claim`, {
      method: "POST",
      headers: reqHeaders,
      body: finalBody,
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok || !data || data.success === false) {
      throw new Error((data && (data.message || data.error)) || `UBI HTTP ${resp.status}`);
    }
    const nextClaimText = data.next_claim_ts
      ? new Date(Number(data.next_claim_ts) * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC"
      : (data.next_claim_time || "24h cooldown");
    $("ubiCooldownLabel").textContent = nextClaimText;
    const displayAmt = data.amount_nusa !== undefined ? String(data.amount_nusa) : formatDecimalUnits(String(data.amount || "0"), 12);
    showNotice(
      notice,
      `UBI claimed: ${displayAmt} NUSA · Streak: ${data.claim_streak ?? 1} · Tx: ${data.transaction_hash || "ok"}`,
      "ok",
    );
    await refreshAll();
  } catch (err) {
    showNotice(notice, `UBI claim failed: ${err.message || err}`, "err");
  }
}

async function onExecuteSwap() {
  const notice = $("swapResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const { from } = swapLegSymbols();
    const amountInUnits = parseDecimalUnits($("swapAmountIn").value.trim(), ASSETS[from].decimals);
    if (amountInUnits <= 0n) throw new Error("Enter positive amount");
    const slip = Number($("swapSlippage").value || "0.005");
    const estOut = state.lastQuote?.outUnits ?? 1n;
    const minOut = estOut > 1n
      ? (estOut * BigInt(Math.round((1 - slip) * 10_000))) / 10_000n || 1n
      : 1n;

    const body = jsonWithBigU128(
      {
        pool_id: state.swapPair,
        trader: state.unlocked.address,
        token_in: from,
        amount_in: amountInUnits.toString(),
        min_amount_out: minOut.toString(),
      },
      ["amount_in", "min_amount_out"],
    );
    const res = await signedPost(state.rpcUrl, "/dex/swap", body);
    const outDec = ASSETS[res.token_out]?.decimals ?? 12;
    showNotice(
      notice,
      `Swapped ${formatDecimalUnits(res.amount_in, ASSETS[from].decimals)} ${from} -> ${formatDecimalUnits(res.amount_out, outDec)} ${res.token_out}`,
      "ok",
    );
    await refreshAll();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function sendValidatorOp(path, payloadObj) {
  const notice = $("stakingResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const res = await signedPost(state.rpcUrl, path, JSON.stringify(payloadObj));
    showNotice(notice, `${path} admitted/executed: ${JSON.stringify(res)}`, "ok");
    await refreshAll();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onVaultMint(e) {
  e.preventDefault();
  const notice = $("vaultResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const asset = $("vaultAsset").value;
    const dec = ASSETS[asset].decimals;
    const collUnits = parseDecimalUnits($("vaultCollateralAmount").value.trim(), dec);
    const payload = JSON.stringify({
      user: state.unlocked.address,
      nusa_amount: asset === "NUSA" ? collUnits.toString() : "0",
      collateral_asset: asset,
      collateral_amount: collUnits.toString(),
    });
    const res = await signedPost(state.rpcUrl, "/stablecoin/mint", payload);
    showNotice(
      notice,
      `Minted ${formatDecimalUnits(res.nusd_minted || "0", 12)} NUSD against ${asset} collateral (CR ${(Number(res.collateral_ratio || 1.5) * 100).toFixed(0)}%)`,
      "ok",
    );
    await refreshAll();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onVaultBurn(e) {
  e.preventDefault();
  const notice = $("vaultResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const burnUnits = parseDecimalUnits($("vaultBurnAmount").value.trim(), 12);
    const payload = JSON.stringify({
      user: state.unlocked.address,
      nusd_amount: burnUnits.toString(),
    });
    const res = await signedPost(state.rpcUrl, "/stablecoin/burn", payload);
    showNotice(
      notice,
      `Burned ${formatDecimalUnits(res.nusd_burned || "0", 12)} NUSD · Returned ${res.collateral_returned} ${res.collateral_asset}`,
      "ok",
    );
    await refreshAll();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

function updateVaultPreview() {
  const asset = $("vaultAsset").value;
  const ratio = asset === "USDC" ? 1.1 : 1.5;
  $("vaultRatioBadge").textContent = `Target CR: ${Math.round(ratio * 100)}%`;
  const val = Number($("vaultCollateralAmount").value.trim() || "0");
  if (!Number.isFinite(val) || val <= 0) {
    $("vaultEstMintLabel").textContent = "0 NUSD";
    return;
  }
  $("vaultEstMintLabel").textContent = `${(val / ratio).toFixed(4)} NUSD`;
}

// ---------------------------------------------------------------- Wire DOM Events

function initUI() {
  loadSavedSettings();
  updateNetworkUI();
  updateWalletChrome();
  updateSwapSideUI();
  updateVaultPreview();

  // Tabs
  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      for (const b of document.querySelectorAll(".tab-btn")) b.classList.toggle("active", b === btn);
      for (const p of document.querySelectorAll(".tab-panel")) {
        p.classList.toggle("hidden", p.id !== `tab-${target}`);
      }
    });
  }

  // Pair selection (scoped strictly to #pairSelector so #importModeSelector pills don't collide)
  for (const pill of document.querySelectorAll("#pairSelector .pair-pill")) {
    pill.addEventListener("click", async () => {
      state.swapPair = pill.dataset.pair;
      state.swapFlipped = false;
      for (const p of document.querySelectorAll("#pairSelector .pair-pill")) p.classList.toggle("active", p === pill);
      updateSwapSideUI();
      await updateSwapQuote();
    });
  }

  $("swapFlipBtn").addEventListener("click", async () => {
    state.swapFlipped = !state.swapFlipped;
    updateSwapSideUI();
    await updateSwapQuote();
  });
  $("swapAmountIn").addEventListener("input", () => { updateSwapQuote(); });
  $("swapSlippage").addEventListener("change", () => { updateSwapQuote(); });
  $("executeSwapBtn").addEventListener("click", onExecuteSwap);

  // Header & Wallet controls
  $("copyAddrBtn").addEventListener("click", async () => {
    if (!state.unlocked) return;
    await navigator.clipboard.writeText(state.unlocked.address).catch(() => {});
    showNotice($("globalNotice"), `Copied ${state.unlocked.address} to clipboard`, "ok");
  });
  $("walletToggleBtn").addEventListener("click", () => {
    if (state.unlocked) {
      state.unlocked = null;
      updateWalletChrome();
      refreshBalances();
      showNotice($("globalNotice"), "Wallet locked (signing keys cleared from memory)", "ok");
    } else {
      openModal(state.keystore ? "unlock" : "create");
    }
  });
  $("quickCreateBtn").addEventListener("click", () => openModal("create"));
  $("quickUnlockBtn").addEventListener("click", () => openModal("unlock"));
  $("importBackupBtn").addEventListener("click", () => openModal("import"));
  $("exportBackupBtn").addEventListener("click", exportBackupJson);
  $("refreshAllBtn").addEventListener("click", refreshAll);
  $("rpcSettingsBtn").addEventListener("click", () => openModal("rpc"));

  // Modals
  $("modalCloseBtn").addEventListener("click", closeModal);
  $("modalConfirmWalletBtn").addEventListener("click", handleWalletModalConfirm);
  $("modalDeleteKeystoreBtn").addEventListener("click", () => {
    localStorage.removeItem(KEYSTORE_STORAGE_KEY);
    state.keystore = null;
    state.unlocked = null;
    updateWalletChrome();
    closeModal();
    showNotice($("globalNotice"), "Local keystore cleared from browser storage", "ok");
  });
  for (const btn of document.querySelectorAll("#importModeSelector .pair-pill")) {
    btn.addEventListener("click", () => setImportMode(btn.dataset.importMode));
  }
  $("importFileInput").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (file) $("importJsonText").value = await file.text();
  });
  $("modalConfirmImportBtn").addEventListener("click", handleImportConfirm);
  $("saveRpcSettingsBtn").addEventListener("click", async () => {
    const rpc = sanitizeSafeOrigin($("rpcUrlInput").value);
    const ubi = sanitizeSafeOrigin($("ubiUrlInput").value);
    if (!rpc || !ubi) {
      showNotice($("modalNotice"), "Endpoints must be relative (/...), localhost/LAN http://, or public https://", "err");
      return;
    }
    state.rpcUrl = rpc;
    state.ubiUrl = ubi;
    state.rpcApiKey = $("rpcApiKeyInput").value.trim();
    saveSettings();
    updateNetworkUI();
    closeModal();
    await refreshAll();
  });

  // Actions
  $("sendTxForm").addEventListener("submit", onSendTx);
  $("claimUbiBtn").addEventListener("click", onClaimUbi);
  $("claimFaucetBtn").addEventListener("click", onClaimFaucet);

  $("stakeForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const validator = $("stakeValidatorAddr").value.trim();
      const amount = parseDecimalUnits($("stakeAmountNusa").value.trim(), 12).toString();
      await sendValidatorOp("/validator/stake", { validator, amount });
    } catch (err) {
      showNotice($("stakingResult"), err.message || String(err), "err");
    }
  });
  $("unstakeBtn").addEventListener("click", async () => {
    try {
      const validator = $("stakeValidatorAddr").value.trim();
      const amount = parseDecimalUnits($("stakeAmountNusa").value.trim(), 12).toString();
      await sendValidatorOp("/validator/unstake", { validator, amount });
    } catch (err) {
      showNotice($("stakingResult"), err.message || String(err), "err");
    }
  });
  $("claimRewardBtn").addEventListener("click", async () => {
    if (!state.unlocked) {
      showNotice($("stakingResult"), "Unlock your wallet first", "err");
      return;
    }
    const pool = encodeURIComponent($("stakingPoolId").value.trim() || "default");
    const player = encodeURIComponent(state.unlocked.address);
    await sendValidatorOp(`/gamefi/staking/claim/${pool}/${player}`, {});
  });
  $("unjailBtn").addEventListener("click", async () => {
    const validator = $("stakeValidatorAddr").value.trim() || state.unlocked?.address || "";
    await sendValidatorOp("/validator/unjail", { validator });
  });

  $("vaultAsset").addEventListener("change", updateVaultPreview);
  $("vaultCollateralAmount").addEventListener("input", updateVaultPreview);
  $("vaultMintForm").addEventListener("submit", onVaultMint);
  $("vaultBurnForm").addEventListener("submit", onVaultBurn);

  refreshAll();
  setInterval(refreshNodeStatus, 10_000);
}

if (typeof document !== "undefined") {
  initUI();
}
