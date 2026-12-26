// ZaraX Web Wallet & dApp Portal Controller (batch 82: receive/QR, history, airdrop)
// Strict DOM sanitation: uses textContent / createElement only (never innerHTML for data).

import {
  DEFAULT_CHAIN_ID,
  KEYSTORE_STORAGE_KEY,
  addressToBytes,
  buildSignedTx,
  bytesToHex,
  createEncryptedWallet,
  decryptKeystore,
  formatDecimalUnits,
  importWalletFromMnemonic,
  importWalletFromSeedHex,
  parseDecimalUnits,
  signedModuleHeaders,
} from "./crypto.js";
import { qrMatrix } from "./qr.js";

const $ = (id) => document.getElementById(id);

const SETTINGS_STORAGE_KEY = "nusa_web_wallet_settings_v1";
const NONCE_STORAGE_KEY = "nusa_web_wallet_nonce_v1";
// Batch 26 honest default: there is NO live public ZaraX RPC /
// mainnet / testnet yet, so the wallet defaults to a LOCAL node
// the user runs themselves (same default as wallet-app,
// web3-client, bridge-relayer and the explorer). It previously
// defaulted to https://rpc.zahran.live, implying a live public
// mainnet endpoint that does not exist. Users with their own
// node can enter its https:// endpoint in RPC settings; the
// choice is stored locally and never sent anywhere else.
export const DEFAULT_RPC_URL = "http://127.0.0.1:8545";
export const DEFAULT_UBI_URL = DEFAULT_RPC_URL;
export const LEGACY_DEFAULT_RPC_URL = "https://rpc.zahran.live";
export const NO_PUBLIC_RPC_NOTICE =
  "Belum ada RPC publik/mainnet/testnet ZaraX yang live. Default wallet ini node lokal " +
  "http://127.0.0.1:8545 (jalankan node Anda sendiri), atau isi endpoint https node Anda " +
  "sendiri di pengaturan RPC.";

/**
 * Resolve a stored endpoint: the pre-batch-26 baked-in default is
 * migrated to the local default (it was never a live public RPC);
 * any other user-entered endpoint is kept as-is.
 */
export function resolveStoredEndpoint(raw) {
  const clean = sanitizeSafeOrigin(raw);
  if (!clean) return null;
  if (clean === LEGACY_DEFAULT_RPC_URL) return DEFAULT_RPC_URL;
  return clean;
}
export const MAINNET_NETWORK_ID = "nusa-mainnet-1";
export const MAINNET_CHAIN_ID = DEFAULT_CHAIN_ID;
export const TESTNET_NETWORK_ID = "nusa-testnet-1";
export const TESTNET_CHAIN_ID = 1313376901;
export const KNOWN_CHAIN_IDS = Object.freeze([MAINNET_CHAIN_ID, TESTNET_CHAIN_ID]);

export const UBI_CLAIM_DISABLED_REASON =
  "Klaim UBI dinonaktifkan sampai verifikasi manusia eksternal/operator dan eligibility dilaporkan oleh node yang sama. Wallet tidak mengirim proof buatan sendiri (alamat sendiri bukan proof).";

export const AIRDROP_NOT_OPEN_REASON =
  "Community airdrop ZaraX (2,000,000 ZRAX) belum dibuka: kriteria kelayakan, snapshot, dan jumlah per orang belum diputuskan Founder, dan backend eligibility belum ada. Tidak ada klaim yang bisa diajukan sekarang — hati-hati penipuan yang meminta seed phrase/private key/biaya.";

/**
 * Validate the native send form before any signing. Returns
 * { ok, errors } with friendly per-field messages; address
 * checksum/format itself is verified by addressToBytes at send
 * time, this layer catches the common user mistakes early.
 */
export function validateSendForm({ to, amount, fee, balanceUnits } = {}) {
  const errors = [];
  const recipient = String(to ?? "").trim();
  if (!recipient) errors.push("Alamat penerima wajib diisi.");
  else if (!/^nusa1[a-z0-9]{38}$/.test(recipient)) {
    errors.push("Alamat penerima harus format nusa1… (43 karakter). Untuk alamat 0x… gunakan form Kirim via Injected Wallet.");
  }
  let amountUnits = null;
  try {
    amountUnits = parseDecimalUnits(String(amount ?? "").trim(), 12);
    if (amountUnits <= 0n) errors.push("Jumlah harus lebih dari 0 ZRAX.");
  } catch {
    errors.push("Jumlah tidak valid — gunakan angka desimal, mis. 10.5.");
  }
  let feeUnits = null;
  try {
    feeUnits = BigInt(String(fee ?? "").trim() || "1");
    if (feeUnits < 0n) errors.push("Fee tidak boleh negatif.");
  } catch {
    errors.push("Fee harus bilangan bulat base units, mis. 1.");
  }
  if (
    amountUnits !== null && feeUnits !== null &&
    balanceUnits !== null && balanceUnits !== undefined &&
    amountUnits + feeUnits > BigInt(balanceUnits)
  ) {
    errors.push("Saldo ZRAX tidak cukup untuk jumlah + fee (saldo diketahui dari node).");
  }
  return { ok: errors.length === 0, errors, amountUnits, feeUnits };
}

// ---- Device-local activity log (batch 82) ----
// Honest scope: this records only actions broadcast from THIS
// browser, labelled as such in the UI. On-chain history comes
// from the explorer indexer when the user configures its API.
export const ACTIVITY_STORAGE_KEY = "zarax_web_wallet_activity_v1";
export const ACTIVITY_MAX_ENTRIES = 50;

export function sanitizeActivityEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const kind = String(entry.kind ?? "").trim().slice(0, 32);
  const label = String(entry.label ?? "").trim().slice(0, 160);
  if (!kind || !label) return null;
  const at = Number(entry.at);
  return {
    kind,
    label,
    hash: typeof entry.hash === "string" ? entry.hash.slice(0, 128) : "",
    address: typeof entry.address === "string" ? entry.address.slice(0, 64) : "",
    at: Number.isFinite(at) && at > 0 ? at : Date.now(),
  };
}

export function appendActivity(list, entry, max = ACTIVITY_MAX_ENTRIES) {
  const clean = sanitizeActivityEntry(entry);
  const base = Array.isArray(list) ? list.map(sanitizeActivityEntry).filter(Boolean) : [];
  if (!clean) return base.slice(0, max);
  return [clean, ...base].slice(0, max);
}

/** Parse an eth_chainId result (hex quantity, decimal string, or number). */
/** Batch 83: pagination window over an already-fetched history list. */
export function historyPage(items, shown, pageSize = 30) {
  const list = Array.isArray(items) ? items : [];
  const size = Math.max(1, Number(pageSize) || 30);
  const count = Math.min(list.length, Math.max(size, Number(shown) || size));
  return { visible: list.slice(0, count), shown: count, total: list.length, hasMore: count < list.length };
}

export function parseNodeChainId(result) {
  if (typeof result === "number" && Number.isSafeInteger(result) && result > 0) return result;
  if (typeof result === "string") {
    const t = result.trim().toLowerCase();
    const n = t.startsWith("0x") ? Number.parseInt(t.slice(2), 16) : /^\d+$/.test(t) ? Number(t) : NaN;
    if (Number.isSafeInteger(n) && n > 0) return n;
  }
  return null;
}

/**
 * Evaluate the node's reported chain id against the known ZaraX networks.
 * Only mainnet/testnet are accepted; anything else (or unparseable) is a
 * mismatch that must block sending.
 */
export function evaluateNodeChainId(result) {
  const actual = parseNodeChainId(result);
  if (actual === MAINNET_CHAIN_ID) {
    return { status: "ok", actual, networkName: MAINNET_NETWORK_ID, error: null };
  }
  if (actual === TESTNET_CHAIN_ID) {
    return { status: "ok", actual, networkName: TESTNET_NETWORK_ID, error: null };
  }
  return {
    status: "mismatch",
    actual,
    networkName: null,
    error: `Chain ID node ${actual === null ? "tidak dapat dibaca" : actual} tidak cocok dengan jaringan ZaraX yang dikenal (mainnet ${MAINNET_CHAIN_ID} / testnet ${TESTNET_CHAIN_ID}).`,
  };
}

// ---------------------------------------------------------------- Swap quote safety (batch 49)

/** Slippage select values are fractions (0.005 = 0.5%). Hard cap 50%:
 * anything above that (or NaN/negative, e.g. a tampered DOM value)
 * would let min_amount_out collapse toward zero. Returns bps. */
export const MAX_SLIPPAGE_BPS = 5000;
export function parseSlippageBps(raw) {
  const v = Number(raw);
  if (!Number.isFinite(v) || v < 0 || v > MAX_SLIPPAGE_BPS / 10_000) {
    throw new Error(`Slippage tidak valid: ${raw}. Pilih 0%–50%.`);
  }
  return Math.round(v * 10_000);
}

/** min_amount_out from a quote, exact BigInt math; never silently 1. */
export function minAmountOut(outUnits, slippageBps) {
  const out = BigInt(outUnits);
  const bps = Number(slippageBps);
  if (out <= 0n) throw new Error("Quote swap nol/kosong — swap dibatalkan.");
  if (!Number.isInteger(bps) || bps < 0 || bps > MAX_SLIPPAGE_BPS) {
    throw new Error(`Slippage bps tidak valid: ${slippageBps}`);
  }
  const min = (out * BigInt(10_000 - bps)) / 10_000n;
  if (min <= 0n) throw new Error("Quote terlalu kecil untuk slippage ini — swap dibatalkan.");
  return min;
}

export const QUOTE_MAX_AGE_MS = 30_000;
/** A cached quote is only usable for the exact pair/direction/amount
 * it was fetched for, and only while fresh. */
export function quoteMatches(quote, { pair, from, to, amountInUnits, now = Date.now() } = {}) {
  if (!quote) return false;
  return quote.pair === pair && quote.from === from && quote.to === to &&
    quote.amountInUnits === BigInt(amountInUnits) &&
    typeof quote.at === "number" && now - quote.at >= 0 && now - quote.at <= QUOTE_MAX_AGE_MS;
}

/**
 * Batch 49 chain-change gate: when the node reports a different known
 * chain than the one the wallet was configured/verified on, the first
 * signing action must be blocked until the user explicitly confirms
 * the new chain. Returns the pending-confirmation object to store, or
 * null when no confirmation is needed. An already-pending confirmation
 * for the same target chain stays pending (re-verifying must not
 * silently clear it).
 */
export function chainChangePending(previousChainId, actualChainId, existingPending = null) {
  if (actualChainId === previousChainId) {
    return existingPending && existingPending.to === actualChainId ? existingPending : null;
  }
  if (existingPending && existingPending.to === actualChainId) return existingPending;
  return { from: previousChainId, to: actualChainId };
}

/**
 * Turn a settled balance fetch into an honest state: a failed/invalid fetch
 * is an error, never a zero balance. A real zero stays { ok: true, value: 0n }.
 */
export function balanceStateFromSettled(settled, pick = (v) => v) {
  if (!settled || settled.status !== "fulfilled") {
    const reason = settled?.reason;
    return { ok: false, value: null, error: String(reason?.message || reason || "fetch gagal") };
  }
  try {
    const raw = pick(settled.value);
    if (raw === undefined || raw === null || String(raw).trim() === "") {
      throw new Error("respons saldo kosong/tidak valid");
    }
    const value = BigInt(String(raw).trim());
    if (value < 0n) throw new Error("respons saldo negatif tidak valid");
    return { ok: true, value, error: null };
  } catch (err) {
    return { ok: false, value: null, error: String(err?.message || err) };
  }
}

/** Display a balance state: failed fetch shows unknown, not 0. */
export function formatBalanceState(balanceState, decimals) {
  return balanceState?.ok ? formatDecimalUnits(balanceState.value, decimals) : "—";
}

export function isMainnetNetwork(chainId = DEFAULT_CHAIN_ID, networkName = MAINNET_NETWORK_ID) {
  const num = Number(chainId);
  const net = String(networkName || "").trim().toLowerCase();
  if (net && net !== MAINNET_NETWORK_ID && net !== "mainnet") return false;
  return num === MAINNET_CHAIN_ID;
}


// ---------------------------------------------------------------- Ethereum (EIP-3085 / eth_*) compatibility
//
// The node exposes an Ethereum JSON-RPC adapter (src/rpc/eth.rs,
// src/core/eth_tx.rs): eth_chainId / eth_getBalance, and signed legacy or
// EIP-1559 transfers admitted as tx v3 (secp256k1). Native base units
// (1 ZRAX = 10^12) are scaled by 10^6 into the 18-decimal wei view, and an
// account's eth address is 0x + the same 20 account bytes as its nusa1
// address. The browser keystore is Ed25519-only (crypto.js has no
// secp256k1 signer), so this wallet cannot sign a v3 tx locally; sending
// is only possible through an injected wallet (MetaMask/Trust/Rabby)
// that signs eth_sendTransaction itself.

export const NUSA_ETH_DECIMALS = 18;
export const WEI_PER_NATIVE_BASE_UNIT = 1_000_000n;
export const ETH_TRANSFER_GAS = 21_000n;

export const NO_INJECTED_WALLET_REASON =
  "Tidak ada injected wallet terdeteksi (window.ethereum kosong). Pasang/aktifkan MetaMask, Trust Wallet, atau Rabby di browser ini, lalu coba lagi — web wallet ini tidak bisa menambahkan jaringan atau menandatangani tx Ethereum tanpa wallet tersebut.";

export const ETH_LOCAL_SIGNING_DISABLED_REASON =
  "Kirim gaya-Ethereum dari keystore lokal dinonaktifkan: keystore browser ini Ed25519, sedangkan tx v3 Ethereum membutuhkan tanda tangan secp256k1 yang tidak dimiliki crypto.js. Gunakan injected wallet (MetaMask/Trust/Rabby) untuk menandatangani, atau kirim ZRAX native (NusaTxV1) dari form di atas.";

/** Ethereum hex quantity ("0x...") for a non-negative integer. */
export function hexQuantity(value) {
  const v = BigInt(value);
  if (v < 0n) throw new Error("Hex quantity tidak boleh negatif");
  return "0x" + v.toString(16);
}

export function isEthAddress(value) {
  return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value.trim());
}

export function normalizeEthAddress(value) {
  if (!isEthAddress(value)) throw new Error(`Alamat Ethereum tidak valid: ${value}`);
  return value.trim().toLowerCase();
}

/** Eth-form address of a native account: 0x + its 20 account bytes. */
export function ethAddressFromNativeAddress(nativeAddress) {
  return "0x" + bytesToHex(addressToBytes(nativeAddress));
}

/** Accept a recipient as 0x... or nusa1...; return the eth form. */
export function recipientToEthAddress(recipient) {
  const t = String(recipient ?? "").trim();
  if (isEthAddress(t)) return t.toLowerCase();
  return ethAddressFromNativeAddress(t); // throws on invalid nusa1 address
}

/**
 * Build EIP-3085 wallet_addEthereumChain params for a known ZaraX network.
 * The RPC URL must be supplied by the user/config: this wallet does not
 * claim any public RPC endpoint is live, and a relative path is useless
 * to an external wallet, so both are rejected instead of guessed.
 */
export function buildAddEthereumChainParams({ chainId, rpcUrl, blockExplorerUrl } = {}) {
  const id = parseNodeChainId(chainId);
  if (id !== MAINNET_CHAIN_ID && id !== TESTNET_CHAIN_ID) {
    throw new Error(
      `Chain ID ${chainId} bukan jaringan ZaraX yang dikenal (mainnet ${MAINNET_CHAIN_ID} / testnet ${TESTNET_CHAIN_ID}).`,
    );
  }
  const rpc = sanitizeSafeOrigin(rpcUrl);
  if (!rpc || !/^https?:\/\//.test(rpc)) {
    throw new Error(
      "RPC URL wajib diisi manual dengan URL absolut http(s) node ZaraX kamu (mis. https://rpc.contoh-kamu.example). Web wallet ini tidak mengklaim ada RPC publik yang live, jadi tidak ada URL bawaan yang ditebak.",
    );
  }
  const params = {
    chainId: hexQuantity(id),
    chainName: id === MAINNET_CHAIN_ID ? "ZaraX Mainnet" : "ZaraX Testnet",
    nativeCurrency: { name: "ZRAX", symbol: "ZRAX", decimals: NUSA_ETH_DECIMALS },
    rpcUrls: [rpc],
  };
  if (blockExplorerUrl !== undefined && blockExplorerUrl !== null && String(blockExplorerUrl).trim() !== "") {
    const explorer = sanitizeSafeOrigin(blockExplorerUrl);
    if (!explorer || !/^https?:\/\//.test(explorer)) {
      throw new Error("Block explorer URL harus URL absolut http(s) atau dikosongkan.");
    }
    params.blockExplorerUrls = [explorer];
  }
  return [params];
}

/** Parse an eth_getBalance hex-quantity result into wei (BigInt). */
export function parseEthBalanceWei(result) {
  if (typeof result !== "string" || !/^0x[0-9a-fA-F]+$/.test(result.trim())) {
    throw new Error(`Respons eth_getBalance tidak valid: ${JSON.stringify(result)}`);
  }
  return BigInt(result.trim().toLowerCase());
}

/** Display wei as ZRAX (18-decimal view; native precision is 12). */
export function formatEthBalanceWei(wei) {
  return formatDecimalUnits(BigInt(wei), NUSA_ETH_DECIMALS, 12);
}

/**
 * Build the eth_sendTransaction params object an injected wallet signs.
 * Amount is entered in ZRAX at native 12-decimal precision and scaled to
 * wei, so it is always a multiple of 10^6 wei as the node requires.
 */
export function buildEthSendTransactionParams({ from, to, amountNusa } = {}) {
  const fromEth = normalizeEthAddress(from);
  const toEth = recipientToEthAddress(to);
  const nativeUnits = parseDecimalUnits(String(amountNusa ?? "").trim(), 12);
  if (nativeUnits <= 0n) throw new Error("Jumlah kirim harus lebih dari 0 ZRAX");
  const valueWei = nativeUnits * WEI_PER_NATIVE_BASE_UNIT;
  return {
    from: fromEth,
    to: toEth,
    value: hexQuantity(valueWei),
    gas: hexQuantity(ETH_TRANSFER_GAS),
  };
}

/** Refuse unless a reported chain id is exactly the expected one. */
export function assertEthChainIdMatches(reportedChainId, expectedChainId, who = "Injected wallet") {
  const actual = parseNodeChainId(reportedChainId);
  if (actual !== expectedChainId) {
    throw new Error(
      `${who} berada di chain ID ${actual === null ? "tidak dapat dibaca" : actual}, bukan ${expectedChainId}. ` +
        `Pengiriman dibatalkan — tambahkan/pindah ke jaringan ZaraX yang benar dulu (Add Network), lalu coba lagi.`,
    );
  }
  return actual;
}

function requireInjectedProvider(provider) {
  if (!provider || typeof provider.request !== "function") {
    throw new Error(NO_INJECTED_WALLET_REASON);
  }
  return provider;
}

/** EIP-3085: ask the injected wallet to add a ZaraX network. */
export async function addZaraXToInjectedWallet(provider, addChainParams) {
  const eth = requireInjectedProvider(provider);
  await eth.request({ method: "wallet_addEthereumChain", params: addChainParams });
  return addChainParams[0].chainId;
}

/**
 * Send via the injected wallet, verifying its chain id first. A mismatch
 * is a hard refusal (no auto-switch, no signature requested) so a tx can
 * never be signed for the wrong chain by accident.
 */
export async function sendEthViaInjectedWallet(provider, { expectedChainId, txParams } = {}) {
  const eth = requireInjectedProvider(provider);
  const reported = await eth.request({ method: "eth_chainId" });
  assertEthChainIdMatches(reported, expectedChainId);
  return eth.request({ method: "eth_sendTransaction", params: [txParams] });
}

function injectedProvider() {
  return typeof window !== "undefined" ? window.ethereum : undefined;
}

// Clean text coin badges — the old token logo SVGs were rejected
// by the Founder (batch 82) and must not be shown.
const ASSETS = {
  ZRAX: { symbol: "ZRAX", decimals: 12, badge: "Z" },
  ZRAXD: { symbol: "ZRAXD", decimals: 12, badge: "Z$", tokenAddr: "0xTOKEN_ZRAXD" },
  WZRAX: { symbol: "WZRAX", decimals: 12, badge: "W", tokenAddr: "0xTOKEN_WZRAX" },
  USDC: { symbol: "USDC", decimals: 6, badge: "$", tokenAddr: "0xTOKEN_USDC" },
};

const PAIRS = {
  "ZRAX-ZRAXD": { a: "ZRAX", b: "ZRAXD", defaultFeeLabel: "0.30%" },
  "ZRAX-USDC": { a: "ZRAX", b: "USDC", defaultFeeLabel: "0.30%" },
  "ZRAXD-USDC": { a: "ZRAXD", b: "USDC", defaultFeeLabel: "0.05%" },
};

const state = {
  rpcUrl: DEFAULT_RPC_URL,
  ubiUrl: DEFAULT_UBI_URL,
  rpcApiKey: "",
  chainId: DEFAULT_CHAIN_ID,
  networkName: MAINNET_NETWORK_ID,
  keystore: null,
  unlocked: null, // { privateKey, publicKeyBytes, publicKeyHex, address, pqPubkeyHex, hybridAddress }
  balances: { ZRAX: null, ZRAXD: null, WZRAX: null, USDC: null }, // null = unknown/not loaded, never a fake 0
  balanceErrors: { ZRAX: null, ZRAXD: null, WZRAX: null, USDC: null },
  explorerApiUrl: "", // optional explorer indexer API for on-chain history/airdrop check
  sequence: null,
  chainIdVerified: false,
  nodeChainId: null,
  chainIdError: "Chain ID node belum terverifikasi. Pengiriman diblokir sampai verifikasi berhasil.",
  moduleNonce: loadNonce(),
  swapPair: "ZRAX-ZRAXD",
  swapFlipped: false,
  poolsCache: {},
  lastQuote: null,
  quoteSeq: 0,
  chainChangePending: null,
  modalMode: null,
  modalBusy: false,
  nativeSendBusy: false,
  moduleSendBusy: false,
  ubiClaimBusy: false,
  ubiClaimStatus: null,
  importMode: "json",
  ethAccount: null, // connected injected-wallet 0x address, if any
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
  const signer = state.unlocked;
  const endpoint = state.rpcUrl;
  const apiKey = state.rpcApiKey;
  if (!signer) throw new Error("Unlock your wallet first to sign this action");
  if (baseUrl !== endpoint) throw new Error("Signing requires the verified node endpoint.");
  if (state.moduleSendBusy) throw new Error("Another module action is in progress.");
  state.moduleSendBusy = true;
  try {
    await assertVerifiedChainId();
    const chainId = state.chainId;
    const assertContext = () => {
      if (state.unlocked !== signer || state.rpcUrl !== endpoint || state.rpcApiKey !== apiKey ||
          state.chainId !== chainId || !state.chainIdVerified || state.chainChangePending) {
        throw new Error("Wallet atau jaringan berubah; periksa dan ulangi.");
      }
    };
    assertContext();
    const ts = Math.floor(Date.now() / 1000);
    const nonce = nextNonce();
    const signedHeaders = await signedModuleHeaders(
      signer, path, bodyString, nonce, ts, { chainId },
    );
    assertContext();
    const headers = { "content-type": "application/json", ...signedHeaders };
    if (apiKey) headers["x-api-key"] = apiKey;
    const resp = await fetch(`${endpoint}${path}`, {
      method: "POST", headers, body: bodyString,
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok) throw new Error((data && (data.error || data.message)) || `HTTP ${resp.status}`);
    if (!data || typeof data !== "object") throw new Error("Response tidak valid; periksa riwayat sebelum mengulang.");
    if (data.error) throw new Error(typeof data.error === "string" ? data.error : JSON.stringify(data.error));
    if (data.success === false) throw new Error(data.message || "Module action failed");
    return data;
  } finally {
    state.moduleSendBusy = false;
  }
}

/**
 * Verify the connected node's chain id via eth_chainId. Known ZaraX networks
 * (mainnet/testnet) are adopted for signing with a visible notice when they
 * differ from the previously configured chain; unknown/unreadable/unreachable
 * chain ids leave the wallet unverified and block sending.
 */
async function verifyChainId() {
  const endpoint = state.rpcUrl;
  const apiKey = state.rpcApiKey;
  const previousChainId = state.chainId;
  const wasVerified = state.chainIdVerified;
  try {
    const result = await rpcJsonRpc("eth_chainId", []);
    if (state.rpcUrl !== endpoint || state.rpcApiKey !== apiKey) return { status: "stale" };
    const evaluated = evaluateNodeChainId(result);
    if (evaluated.status !== "ok") throw new Error(evaluated.error);
    state.nodeChainId = evaluated.actual;
    state.chainId = evaluated.actual;
    state.networkName = evaluated.networkName;
    state.chainIdVerified = true;
    state.chainIdError = null;
    // Batch 49: a chain change blocks the first signing action until
    // the user explicitly confirms (button in the notice). Merely
    // showing a notice while the next click signs on the new chain
    // is how funds end up on the wrong network.
    state.chainChangePending = chainChangePending(
      previousChainId, evaluated.actual, state.chainChangePending,
    );
    updateNetworkUI();
    updateUbiClaimButton();
    const noticeEl = $("chainIdNotice");
    if (noticeEl && state.chainChangePending) {
      const pending = state.chainChangePending;
      showNotice(
        noticeEl,
        `Node terhubung ke ${evaluated.networkName} (chain ID ${pending.to}), bukan chain ID sebelumnya ${pending.from}. ` +
          `Pengiriman pertama diblokir sampai kamu mengonfirmasi jaringan ini.`,
        "err",
      );
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn";
      btn.textContent = `Saya paham, pakai chain ID ${pending.to}`;
      btn.addEventListener("click", () => {
        if (state.chainChangePending && state.chainChangePending.to === pending.to) {
          state.chainChangePending = null;
          saveSettings();
          hideNotice(noticeEl);
          updateUbiClaimButton();
        }
      });
      noticeEl.appendChild(document.createTextNode(" "));
      noticeEl.appendChild(btn);
    } else if (noticeEl && !wasVerified) {
      hideNotice(noticeEl);
    }
    return evaluated;
  } catch (err) {
    if (state.rpcUrl !== endpoint || state.rpcApiKey !== apiKey) return { status: "stale" };
    state.chainIdVerified = false;
    state.nodeChainId = null;
    state.chainIdError =
      `Chain ID node tidak terverifikasi: ${err.message || err} ` +
      `Pengiriman diblokir sampai node mainnet (${MAINNET_CHAIN_ID}) atau testnet (${TESTNET_CHAIN_ID}) terhubung.`;
    updateNetworkUI();
    updateUbiClaimButton();
    const noticeEl = $("chainIdNotice");
    if (noticeEl) showNotice(noticeEl, state.chainIdError, "err");
    return { status: "unverified", actual: null, networkName: null, error: state.chainIdError };
  }
}

async function assertVerifiedChainId() {
  const verified = await verifyChainId();
  if (verified.status !== "ok" || !state.chainIdVerified) {
    throw new Error(state.chainIdError || "Chain ID node belum terverifikasi; pengiriman diblokir.");
  }
  if (state.chainChangePending) {
    throw new Error(
      `Chain berubah ${state.chainChangePending.from} → ${state.chainChangePending.to}. ` +
        `Konfirmasi dulu lewat tombol di pemberitahuan jaringan sebelum mengirim.`,
    );
  }
}

// ---------------------------------------------------------------- Settings & Keystore

function loadSavedSettings() {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      const rpc = resolveStoredEndpoint(parsed.rpcUrl);
      const ubi = resolveStoredEndpoint(parsed.ubiUrl);
      if (rpc) state.rpcUrl = rpc;
      if (ubi) state.ubiUrl = ubi;
      const explorer = sanitizeSafeOrigin(parsed.explorerApiUrl);
      if (explorer) state.explorerApiUrl = explorer;
      // Previously confirmed chain (batch 49): only a known ZaraX id is
      // restored; verifyChainId still re-checks the node and blocks
      // the first action if the node now reports a different chain.
      const savedChain = parseNodeChainId(parsed.confirmedChainId);
      if (savedChain !== null && KNOWN_CHAIN_IDS.includes(savedChain)) {
        state.chainId = savedChain;
        state.networkName = savedChain === MAINNET_CHAIN_ID ? MAINNET_NETWORK_ID : TESTNET_NETWORK_ID;
      }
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
  const explorerInput = $("explorerApiUrlInput");
  if (explorerInput) explorerInput.value = state.explorerApiUrl;
}

function updateNetworkUI() {
  const mainnet = isMainnetNetwork(state.chainId, state.networkName);
  const netLabelEl = $("networkLabel");
  if (netLabelEl) {
    const chainLabel = mainnet ? "Mainnet-ID" : "Testnet";
    const label = state.rpcUrl === DEFAULT_RPC_URL ? `Local node · ${chainLabel}` : chainLabel;
    netLabelEl.textContent = state.chainIdVerified ? label : `${label} (belum terverifikasi)`;
  }
  const chainBadgeEl = $("chainIdBadge");
  if (chainBadgeEl) {
    chainBadgeEl.textContent = String(state.chainId);
  }
  const faucetBtn = $("claimFaucetBtn");
  if (faucetBtn) {
    faucetBtn.classList.toggle("hidden", mainnet);
    faucetBtn.disabled = mainnet || !state.chainIdVerified;
  }
}

function saveSettings() {
  try {
    localStorage.setItem(
      SETTINGS_STORAGE_KEY,
      JSON.stringify({ rpcUrl: state.rpcUrl, ubiUrl: state.ubiUrl, explorerApiUrl: state.explorerApiUrl, confirmedChainId: state.chainChangePending ? state.chainChangePending.from : state.chainId }),
    );
  } catch {
    // ignore
  }
}

function updateWalletChrome() {
  state.ubiClaimStatus = null;
  if ($("claimUbiBtn")) $("claimUbiBtn").disabled = true;
  const hasKs = Boolean(state.keystore);
  $("quickCreateBtn").classList.toggle("hidden", hasKs);
  $("importBackupBtn").classList.toggle("hidden", hasKs);
  const unlocked = state.unlocked;
  renderReceive();
  renderLocalActivity();
  const airdropAddr = $("walletAirdropAddress");
  if (airdropAddr) airdropAddr.textContent = currentReceiveAddress() || "— belum ada wallet —";

  if (unlocked) {
    $("copyAddrBtn").classList.remove("hidden");
    $("addrBadgeText").textContent = shortAddr(unlocked.address);
    $("walletToggleBtn").textContent = "Lock Wallet";
    $("walletGateTitle").textContent = `Wallet Active · ${shortAddr(unlocked.address)}`;
    $("walletGateDesc").textContent = "Local signing · encrypted keystore · full address under Receive";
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

// ---------------------------------------------------------------- Receive, History, Airdrop (batch 82)

function currentReceiveAddress() {
  return state.unlocked?.address || state.keystore?.address || "";
}

/** Draw the receive QR locally (qr.js, zero network). */
function renderReceive() {
  const addr = currentReceiveAddress();
  const addrEl = $("receiveAddress");
  const canvas = $("receiveQrCanvas");
  const emptyEl = $("receiveEmpty");
  const copyBtn = $("copyReceiveBtn");
  if (!addrEl || !canvas) return;
  if (!addr) {
    addrEl.textContent = "Belum ada wallet — buat atau import wallet dulu untuk menerima ZRAX.";
    canvas.classList.add("hidden");
    emptyEl?.classList.remove("hidden");
    if (copyBtn) copyBtn.disabled = true;
    return;
  }
  addrEl.textContent = addr;
  emptyEl?.classList.add("hidden");
  if (copyBtn) copyBtn.disabled = false;
  try {
    const qr = qrMatrix(addr);
    const quiet = 4;
    const scale = Math.max(4, Math.floor(220 / (qr.size + quiet * 2)));
    const px = (qr.size + quiet * 2) * scale;
    canvas.width = px;
    canvas.height = px;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = "#241923";
    for (let y = 0; y < qr.size; y++) {
      for (let x = 0; x < qr.size; x++) {
        if (qr.modules[y][x]) {
          ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
        }
      }
    }
    canvas.classList.remove("hidden");
    canvas.setAttribute("aria-label", `QR code alamat terima ${addr}`);
  } catch {
    // QR is a convenience; the copyable address stays authoritative.
    canvas.classList.add("hidden");
  }
  const note = $("receiveNote");
  if (note) {
    note.textContent = state.unlocked
      ? "Pindai QR atau salin alamat ini untuk menerima ZRAX native (nusa1…). QR dibuat lokal di perangkatmu."
      : "Wallet terkunci — alamat terima tetap aman dibagikan (menerima tidak butuh unlock). QR dibuat lokal di perangkatmu.";
  }
}

function loadActivity() {
  try {
    const raw = localStorage.getItem(ACTIVITY_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.map(sanitizeActivityEntry).filter(Boolean) : [];
  } catch {
    return [];
  }
}

function recordActivity(entry) {
  try {
    const next = appendActivity(loadActivity(), {
      ...entry,
      address: entry.address || currentReceiveAddress(),
    });
    localStorage.setItem(ACTIVITY_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // storage unavailable: activity log is best-effort only
  }
  renderLocalActivity();
}

function copyHashButton(hash) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn-ghost-sm";
  btn.textContent = "Copy hash";
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(hash);
      btn.textContent = "Copied";
    } catch { btn.textContent = "Clipboard unavailable"; }
    setTimeout(() => { btn.textContent = "Copy hash"; }, 1500);
  });
  return btn;
}

function activityRow(item) {
  const li = document.createElement("li");
  li.className = "activity-item";
  const main = document.createElement("div");
  const label = document.createElement("div");
  label.textContent = item.label;
  const meta = document.createElement("div");
  meta.className = "muted mono activity-meta";
  const when = new Date(item.at).toLocaleString("id-ID");
  meta.textContent = item.hash ? `${when} · ${shortAddr(item.hash)}` : when;
  main.append(label, meta);
  li.appendChild(main);
  if (item.hash) li.appendChild(copyHashButton(item.hash));
  return li;
}

function renderLocalActivity() {
  const list = $("localActivityList");
  if (!list) return;
  const addr = currentReceiveAddress();
  const items = loadActivity().filter((i) => !addr || !i.address || i.address === addr);
  list.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "Belum ada aktivitas dari browser ini. Kiriman yang kamu broadcast dari wallet ini akan tercatat di sini (hanya di perangkat ini).";
    list.appendChild(li);
    return;
  }
  for (const item of items) list.appendChild(activityRow(item));
}

/** On-chain history via the user-configured explorer indexer API. */
async function refreshOnchainHistory() {
  const list = $("onchainHistoryList");
  const status = $("onchainHistoryStatus");
  if (!list || !status) return;
  const addr = currentReceiveAddress();
  list.replaceChildren();
  if (!addr) {
    status.textContent = "Buat/import wallet dulu untuk melihat riwayat on-chain.";
    return;
  }
  if (!state.explorerApiUrl) {
    status.textContent =
      "Riwayat on-chain butuh API explorer (indexer). Isi URL-nya di pengaturan RPC — wallet tidak menebak endpoint publik yang belum live.";
    return;
  }
  status.textContent = "Memuat riwayat dari explorer…";
  try {
    const resp = await fetch(
      `${state.explorerApiUrl}/api/address/${encodeURIComponent(addr)}/history`,
    );
    if (!resp.ok) throw new Error(`explorer API ${resp.status}`);
    const data = await resp.json();
    const history = Array.isArray(data?.history) ? data.history : [];
    if (history.length === 0) {
      status.textContent = "Indexer tidak menemukan aktivitas untuk alamat ini (bisa jadi alamat baru atau indexer belum mengejar tip).";
      return;
    }
    status.textContent = `${history.length} aktivitas tercatat di indexer${data.indexed_tip_height !== undefined ? ` (tip terindeks #${data.indexed_tip_height})` : ""}.`;
    let shown = 30;
    const renderRows = () => {
      list.replaceChildren();
      const page = historyPage(history, shown, 30);
      for (const item of page.visible) {
      const li = document.createElement("li");
      li.className = "activity-item";
      const label = document.createElement("div");
      const kind = item.kind === "module_op" ? (item.path || "module op") : (item.direction || "tx");
      const amount =
        item.amount !== undefined && item.amount !== null
          ? ` · ${formatDecimalUnits(String(item.amount), 12)} ZRAX`
          : "";
      label.textContent = `#${item.height ?? "—"} · ${kind}${amount}`;
      const meta = document.createElement("div");
      meta.className = "muted mono activity-meta";
        meta.textContent = item.hash ? shortAddr(item.hash) : "";
        li.append(label, meta);
        if (item.hash) li.appendChild(copyHashButton(item.hash));
        list.appendChild(li);
      }
      if (page.hasMore) {
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-ghost-sm";
        btn.textContent = `Tampilkan lebih banyak (${page.shown} dari ${page.total})`;
        btn.addEventListener("click", () => { shown += 30; renderRows(); });
        li.appendChild(btn);
        list.appendChild(li);
      }
    };
    renderRows();
  } catch (err) {
    status.textContent = `Riwayat on-chain gagal dimuat (${err.message}). Ini bukan berarti tidak ada transaksi — periksa URL API explorer di pengaturan.`;
  }
}

/** Airdrop tab: honest status + own-address facts, never a claim. */
async function refreshAirdropTab() {
  const statusEl = $("walletAirdropStatus");
  if (statusEl) statusEl.textContent = AIRDROP_NOT_OPEN_REASON;
  const addrEl = $("walletAirdropAddress");
  const addr = currentReceiveAddress();
  if (addrEl) addrEl.textContent = addr || "— belum ada wallet —";
  const factsEl = $("walletAirdropFacts");
  if (!factsEl) return;
  if (!addr) {
    factsEl.textContent = "Buat/import wallet dulu; alamatmu adalah satu-satunya yang perlu disiapkan.";
    return;
  }
  if (!state.explorerApiUrl) {
    factsEl.textContent =
      "Fakta on-chain alamatmu belum dibaca (API explorer belum diatur). Kelayakan tetap belum dapat ditentukan sampai kriteria diumumkan Founder.";
    return;
  }
  factsEl.textContent = "Membaca fakta on-chain alamatmu dari explorer…";
  try {
    const enc = encodeURIComponent(addr);
    const [acctResp, histResp] = await Promise.all([
      fetch(`${state.explorerApiUrl}/api/address/${enc}`).catch(() => null),
      fetch(`${state.explorerApiUrl}/api/address/${enc}/history`).catch(() => null),
    ]);
    const acct = acctResp?.ok ? await acctResp.json().catch(() => null) : null;
    const hist = histResp?.ok ? await histResp.json().catch(() => null) : null;
    const facts = [];
    if (acct?.balance !== undefined && acct?.balance !== null) {
      facts.push(`saldo ${formatDecimalUnits(String(acct.balance), 12)} ZRAX`);
    }
    if (Array.isArray(hist?.history)) facts.push(`${hist.history.length} aktivitas tercatat`);
    factsEl.textContent = facts.length
      ? `Fakta on-chain saat ini: ${facts.join(" · ")}. Kelayakan airdrop tetap belum dapat ditentukan (kriteria belum diputuskan) — ini bukan janji alokasi.`
      : "Data on-chain alamatmu belum terbaca dari explorer. Kelayakan tetap belum dapat ditentukan.";
  } catch {
    factsEl.textContent = "Gagal membaca explorer. Kelayakan tetap belum dapat ditentukan.";
  }
}

// ---------------------------------------------------------------- Modal Handling

function openModal(mode) {
  if (state.modalBusy) return;
  if ((mode === "create" || mode === "import") && state.keystore) {
    showNotice($("globalNotice"), "Backup wallet aktif sebelum reset; satu keystore lokal didukung.", "err");
    return;
  }
  state.modalMode = mode;
  hideNotice($("modalNotice"));
  $("modalWalletPane").classList.add("hidden");
  $("modalImportPane").classList.add("hidden");
  $("modalRpcPane").classList.add("hidden");
  $("modalMnemonicPane").classList.add("hidden");
  clearMnemonicPane();

  if (mode === "create" || mode === "unlock") {
    $("modalTitle").textContent = mode === "create"
      ? "Create Encrypted Browser Wallet"
      : `Unlock ${shortAddr(state.keystore?.address || "")}`;
    $("walletPassword").value = "";
    $("walletPassword").placeholder = mode === "create"
      ? "Minimum 12 karakter (password keystore baru)"
      : "Password keystore Anda (keystore lama tetap bisa dibuka)";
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
    const explorerInput = $("explorerApiUrlInput");
    if (explorerInput) explorerInput.value = state.explorerApiUrl;
    $("modalRpcPane").classList.remove("hidden");
  }
  $("modalBackdrop").classList.remove("hidden");
}

function clearMnemonicPane() {
  const words = $("mnemonicWords");
  if (words) words.value = "";
  const ack = $("mnemonicAck");
  if (ack) ack.checked = false;
  const done = $("mnemonicDoneBtn");
  if (done) done.disabled = true;
}

function closeModal(force = false) {
  if (state.modalBusy && !force) return;
  if (!$("modalMnemonicPane").classList.contains("hidden") && !$("mnemonicAck").checked) return;
  for (const id of ["walletPassword", "pqPubkeyInput", "importPassword", "importJsonText", "importMnemonicText", "importBip39Passphrase", "importRawHex", "importFileInput"]) {
    if ($(id)) $(id).value = "";
  }
  // Never leave a recovery phrase sitting in the DOM.
  clearMnemonicPane();
  $("modalBackdrop").classList.add("hidden");
  state.modalMode = null;
  $("modalCloseBtn").disabled = false;
}

/** Show the one-time recovery phrase with its warning + ack gate. */
function showMnemonicPane(mnemonic, address) {
  $("modalWalletPane").classList.add("hidden");
  $("modalImportPane").classList.add("hidden");
  $("modalRpcPane").classList.add("hidden");
  $("modalTitle").textContent = "Catat Seed Phrase — Ditampilkan Sekali";
  $("mnemonicAddress").textContent = address;
  $("mnemonicWords").value = mnemonic;
  $("mnemonicAck").checked = false;
  $("mnemonicDoneBtn").disabled = true;
  $("modalMnemonicPane").classList.remove("hidden");
  $("modalCloseBtn").disabled = true;
  $("modalBackdrop").classList.remove("hidden");
}

async function handleWalletModalConfirm() {
  if (state.modalBusy) return;
  state.modalBusy = true;
  $("modalConfirmWalletBtn").disabled = true;
  $("modalCloseBtn").disabled = true;
  const pwd = $("walletPassword").value;
  // Capture before try: the finally block referenced an undefined
  // `mode` (ReferenceError on every create/unlock attempt, masking
  // the real result). state.modalMode may also change mid-await.
  const mode = state.modalMode;
  try {
    if (mode === "create") {
      if (state.keystore || localStorage.getItem(KEYSTORE_STORAGE_KEY)) throw new Error("Wallet lokal sudah ada; backup dan reset terlebih dahulu.");
      const pqHex = $("pqPubkeyInput").value.trim();
      const { keystore, keypair, mnemonic } = await createEncryptedWallet(pwd, pqHex ? { pqPubkeyHex: pqHex } : {});
      // Save the encrypted keystore BEFORE showing the phrase, so a
      // shown phrase always belongs to a wallet that exists. The
      // phrase itself is never stored anywhere.
      if (localStorage.getItem(KEYSTORE_STORAGE_KEY)) throw new Error("Wallet lokal sudah ada; backup dan reset terlebih dahulu.");
      localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(keystore));
      state.keystore = keystore;
      state.unlocked = keypair;
      updateWalletChrome();
      showMnemonicPane(mnemonic, keypair.address);
      showNotice($("globalNotice"), "Wallet created and encrypted locally. Keep your backup safe.", "ok");
    } else if (mode === "unlock") {
      if (!state.keystore) throw new Error("No local keystore saved");
      state.unlocked = await decryptKeystore(state.keystore, pwd);
      updateWalletChrome();
      closeModal(true);
      showNotice($("globalNotice"), `Wallet unlocked: ${state.unlocked.address}`, "ok");
      await refreshAll();
    }
  } catch (err) {
    showNotice($("modalNotice"), err.message || String(err), "err");
  } finally {
    state.modalBusy = false;
    $("modalConfirmWalletBtn").disabled = false;
    $("modalCloseBtn").disabled = !$("modalMnemonicPane").classList.contains("hidden") && !$("mnemonicAck").checked;
    $("walletPassword").value = "";
    $("walletPassword").placeholder = mode === "create"
      ? "Minimum 12 karakter (password keystore baru)"
      : "Password keystore Anda (keystore lama tetap bisa dibuka)";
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
  if (state.modalBusy) return;
  state.modalBusy = true;
  $("modalConfirmImportBtn").disabled = true;
  $("modalCloseBtn").disabled = true;
  const pwd = $("importPassword").value;
  try {
    if (state.keystore || localStorage.getItem(KEYSTORE_STORAGE_KEY)) throw new Error("Wallet lokal sudah ada; backup dan reset terlebih dahulu.");
    let candidate;
    if (state.importMode === "mnemonic") {
      const phrase = $("importMnemonicText").value.trim();
      const passphrase = $("importBip39Passphrase").value;
      const account = Number.parseInt($("importAccountIndex").value || "0", 10);
      const { keystore, keypair } = await importWalletFromMnemonic(phrase, pwd, { passphrase, account });
      candidate = { keystore, keypair };
      $("importMnemonicText").value = "";
      $("importBip39Passphrase").value = "";
    } else if (state.importMode === "hex") {
      const hex = $("importRawHex").value.trim();
      const { keystore, keypair } = await importWalletFromSeedHex(hex, pwd);
      candidate = { keystore, keypair };
      $("importRawHex").value = "";
    } else {
      const raw = $("importJsonText").value.trim();
      if (!raw) throw new Error("Select a backup JSON file or paste its content");
      if (/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
        const { keystore, keypair } = await importWalletFromSeedHex(raw, pwd);
        candidate = { keystore, keypair };
      } else {
        const parsed = JSON.parse(raw);
        if (parsed.format === "nusa-web-keystore-v1") {
          const kp = await decryptKeystore(parsed, pwd);
          candidate = { keystore: parsed, keypair: kp };
        } else if (parsed.private_key && /^(0x)?[0-9a-fA-F]{64}$/.test(parsed.private_key)) {
          const { keystore, keypair } = await importWalletFromSeedHex(parsed.private_key, pwd);
          candidate = { keystore, keypair };
        } else {
          throw new Error("Recognized JSON formats: nusa-web-keystore-v1 or CLI v1 keyfile");
        }
      }
    }
    if (!candidate || localStorage.getItem(KEYSTORE_STORAGE_KEY)) throw new Error("Wallet lokal sudah ada atau impor tidak lengkap.");
    localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(candidate.keystore));
    state.keystore = candidate.keystore;
    state.unlocked = candidate.keypair;
    updateWalletChrome();
    closeModal(true);
    showNotice($("globalNotice"), `Imported & encrypted wallet ${state.unlocked.address}`, "ok");
    await refreshAll();
  } catch (err) {
    showNotice($("modalNotice"), err.message || String(err), "err");
  } finally {
    state.modalBusy = false;
    $("modalConfirmImportBtn").disabled = false;
    $("modalCloseBtn").disabled = false;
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
      verifyChainId(),
    ]);
    if (health || latest) {
      $("rpcDot").className = state.chainIdVerified ? "dot online" : "dot offline";
      $("rpcStatusText").textContent = state.chainIdVerified
        ? "Node Connected"
        : "Chain ID tidak terverifikasi";
      $("blockHeight").textContent =
        latest && latest.height !== undefined && latest.height !== null ? String(latest.height) : "—";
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
    state.balances = { ZRAX: null, ZRAXD: null, WZRAX: null, USDC: null };
    state.balanceErrors = { ZRAX: null, ZRAXD: null, WZRAX: null, USDC: null };
    state.sequence = null;
    $("balNusa").textContent = "—";
    $("balNusaRaw").textContent = "—";
    $("balNusd").textContent = "—";
    if ($("balWzrax")) $("balWzrax").textContent = "—";
    $("balUsdc").textContent = "—";
    hideNotice($("balanceNotice"));
    updateSwapSideUI();
    return;
  }
  const signer = state.unlocked;
  const endpoint = state.rpcUrl;
  const addr = signer.address;
  const [nusaSettled, seqSettled, nusdSettled, wzraxSettled, usdcSettled] = await Promise.allSettled([
    rpcJsonRpc("nusa_getBalance", [addr]),
    rpcJsonRpc("nusa_getSequence", [addr]),
    rpcGet(`/token/balance/0xTOKEN_ZRAXD/${encodeURIComponent(addr)}`),
    rpcGet(`/token/balance/0xTOKEN_WZRAX/${encodeURIComponent(addr)}`),
    rpcGet(`/token/balance/0xTOKEN_USDC/${encodeURIComponent(addr)}`),
  ]);

  if (state.unlocked !== signer || state.rpcUrl !== endpoint) return;
  const nusa = balanceStateFromSettled(nusaSettled);
  const nusd = balanceStateFromSettled(nusdSettled, (v) => v?.balance);
  const wzrax = balanceStateFromSettled(wzraxSettled, (v) => v?.balance);
  const usdc = balanceStateFromSettled(usdcSettled, (v) => v?.balance);
  state.balances = {
    ZRAX: nusa.ok ? nusa.value : null,
    ZRAXD: nusd.ok ? nusd.value : null,
    WZRAX: wzrax.ok ? wzrax.value : null,
    USDC: usdc.ok ? usdc.value : null,
  };
  state.balanceErrors = { ZRAX: nusa.error, ZRAXD: nusd.error, WZRAX: wzrax.error, USDC: usdc.error };
  state.sequence =
    seqSettled.status === "fulfilled" && Number.isFinite(Number(seqSettled.value))
      ? Number(seqSettled.value)
      : null;

  $("balNusa").textContent = formatBalanceState(nusa, 12);
  $("balNusaRaw").textContent = nusa.ok ? nusa.value.toString() : `gagal dimuat (${nusa.error})`;
  $("balNusd").textContent = formatBalanceState(nusd, 12);
  $("balNusd").title = nusd.ok ? "" : `Saldo gagal dimuat: ${nusd.error}`;
  if ($("balWzrax")) {
    $("balWzrax").textContent = formatBalanceState(wzrax, 12);
    $("balWzrax").title = wzrax.ok ? "" : `Saldo gagal dimuat: ${wzrax.error}`;
  }
  $("balUsdc").textContent = formatBalanceState(usdc, 6);
  $("balUsdc").title = usdc.ok ? "" : `Saldo gagal dimuat: ${usdc.error}`;

  const failures = [
    ["ZRAX", nusa],
    ["ZRAXD", nusd],
    ["WZRAX", wzrax],
    ["USDC", usdc],
  ].filter(([, b]) => !b.ok);
  if (seqSettled.status !== "fulfilled") {
    failures.push(["sequence", { error: String(seqSettled.reason?.message || seqSettled.reason || "fetch gagal") }]);
  }
  if (failures.length > 0) {
    showNotice(
      $("balanceNotice"),
      `Saldo gagal dimuat: ${failures.map(([sym, b]) => `${sym} (${b.error})`).join("; ")}. ` +
        `Tanda "—" berarti saldo tidak diketahui, bukan 0.`,
      "err",
    );
  } else {
    hideNotice($("balanceNotice"));
  }
  updateSwapSideUI();
}

// Amounts are base-unit strings from L1, not human-readable floats.
export function ubiStatusText(status) {
  if (!status || typeof status.verified !== "boolean") return "— tidak diketahui";
  if (!status.verified) return "Belum terverifikasi";
  if (status.eligible_now === true) return "Eligible menurut node; klaim memerlukan wallet aktif dan node yang sama";
  if (Number.isSafeInteger(status.cooldown_remaining_secs) && status.cooldown_remaining_secs > 0) {
    return `Cooldown ${Math.ceil(status.cooldown_remaining_secs / 60)} menit`;
  }
  return "Terverifikasi; belum eligible menurut node";
}

export function canClaimRegisteredUbi(status, address) {
  return Boolean(address && status?.address === address && status.verified === true && status.eligible_now === true);
}

function updateUbiClaimButton() {
  const btn = $("claimUbiBtn");
  if (!btn) return;
  const snapshot = state.ubiClaimStatus;
  const enabled = !state.ubiClaimBusy && state.unlocked && state.chainIdVerified && !state.chainChangePending &&
    state.ubiUrl === state.rpcUrl && snapshot?.endpoint === state.rpcUrl && snapshot?.chainId === state.chainId &&
    snapshot?.signer === state.unlocked && canClaimRegisteredUbi(snapshot.status, state.unlocked.address);
  btn.disabled = !enabled;
  btn.textContent = enabled ? "Claim UBI" : "Claim UBI (perlu eligibility)";
}

async function refreshUbiStatus() {
  const endpoint = state.ubiUrl;
  const addr = currentReceiveAddress();
  const signer = state.unlocked;
  const chainId = state.chainId;
  state.ubiClaimStatus = null;
  updateUbiClaimButton();
  const hdrs = state.rpcApiKey && endpoint === state.rpcUrl ? { "x-api-key": state.rpcApiKey } : {};
  const current = () => state.ubiUrl === endpoint && currentReceiveAddress() === addr;
  $("ubiCooldownLabel").textContent = addr ? "Memuat…" : "Buat atau impor wallet";
  try {
    const resp = await fetch(`${endpoint}/ubi/pool`, { headers: hdrs });
    const pool = await resp.json();
    if (!resp.ok || !pool || typeof pool !== "object") throw new Error("offline");
    if (!current()) return;
    const remaining = pool.pool_balance ?? pool.pool_remaining;
    const balance = remaining === undefined ? null : BigInt(String(remaining));
    $("ubiStatusLabel").textContent = "Pool tersedia (operator verification required)";
    $("ubiPoolBalance").textContent = balance === null || balance < 0n ? "— tidak diketahui" : `${formatDecimalUnits(balance, 12)} ZRAX`;
    const daily = pool.claim_amount_preview ?? pool.estimated_next_daily_amount;
    const label = pool.claim_amount_locked_today === true && pool.claim_amount_preview != null ? "jumlah hari ini; tidak menjamin eligible" : "estimasi, bukan jaminan";
    $("ubiEstimateLabel").textContent = typeof daily === "string" && /^\d+$/.test(daily)
      ? `${formatDecimalUnits(daily, 12, 12)} ZRAX (${label})`
      : "— tidak diketahui";
  } catch {
    if (!current()) return;
    $("ubiStatusLabel").textContent = "Status pool belum tersedia";
    $("ubiPoolBalance").textContent = "—";
    $("ubiEstimateLabel").textContent = "—";
  }
  if (!addr) return;
  try {
    const resp = await fetch(`${endpoint}/ubi/status/${encodeURIComponent(addr)}`, { headers: hdrs });
    const status = await resp.json();
    if (!resp.ok || status?.address !== addr) throw new Error("bad status");
    if (current()) {
      $("ubiCooldownLabel").textContent = ubiStatusText(status);
      if (signer === state.unlocked && chainId === state.chainId && endpoint === state.rpcUrl) {
        state.ubiClaimStatus = { status, endpoint, chainId, signer };
      }
      updateUbiClaimButton();
    }
  } catch {
    if (current()) $("ubiCooldownLabel").textContent = "— status alamat tidak diketahui";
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
      tdStake.textContent = `${formatDecimalUnits(wRaw, 12, 2)} ZRAX`;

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
        tdShare.textContent = `${pct.toFixed(2)}%`;
      } else {
        tdShare.textContent = isSusp ? "0.00% · Paused" : "Equal";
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
    $("vaultTotalSupply").textContent = `${formatDecimalUnits(stats.nusd_supply || "0", 12, 2)} ZRAXD`;
    const price = Number(stats.current_price);
    $("vaultMarketPrice").textContent = Number.isFinite(price) && price > 0 ? `$${price.toFixed(4)}` : "—";
    $("vaultPriceLabel").textContent = $("vaultMarketPrice").textContent;
    $("vaultPegDev").textContent = stats.peg_deviation || "—";
  } catch {
    $("vaultMarketPrice").textContent = "—";
    $("vaultPriceLabel").textContent = "—";
    $("vaultPegDev").textContent = "—";
  }

  if (!state.unlocked) {
    renderVaultHealth(100, "No Debt", "-", "-");
    return;
  }

  try {
    const pos = await rpcGet(`/stablecoin/position/${encodeURIComponent(state.unlocked.address)}`);
    if (pos.error) {
      renderVaultHealth(100, "No Position", "0", "0 ZRAXD");
    } else {
      const dec = ASSETS[pos.collateral_asset]?.decimals ?? 12;
      const collText = `${formatDecimalUnits(pos.collateral_amount || "0", dec, 4)} ${pos.collateral_asset || "ZRAX"}`;
      const debtText = `${formatDecimalUnits(pos.nusd_minted || "0", 12, 4)} ZRAXD`;
      const crNum = Number(pos.collateral_ratio || 100);
      renderVaultHealth(crNum, pos.health_status || "safe", collText, debtText);
    }
  } catch {
    renderVaultHealth(100, "No Position", "0", "0 ZRAXD");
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
    refreshEthBalance(),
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

function setCoinIcon(badgeEl, usdcEl, symbol) {
  if (symbol === "USDC") {
    badgeEl.classList.add("hidden");
    usdcEl.classList.remove("hidden");
  } else {
    usdcEl.classList.add("hidden");
    badgeEl.classList.remove("hidden");
    badgeEl.textContent = ASSETS[symbol].badge;
    badgeEl.title = symbol;
  }
}

function updateSwapSideUI() {
  const { from, to } = swapLegSymbols();
  $("swapFromSymbol").textContent = from;
  $("swapToSymbol").textContent = to;
  setCoinIcon($("swapFromIcon"), $("swapFromUsdc"), from);
  setCoinIcon($("swapToIcon"), $("swapToUsdc"), to);

  const balLabel = (sym) =>
    state.balances[sym] === null || state.balances[sym] === undefined
      ? "Bal: — (tidak diketahui)"
      : `Bal: ${formatDecimalUnits(state.balances[sym], ASSETS[sym].decimals)}`;
  $("swapFromBalance").textContent = balLabel(from);
  $("swapToBalance").textContent = balLabel(to);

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

async function fetchSwapQuote(pair, from, to, amountInUnits) {
  const quote = await rpcGet(
    `/dex/quote/${encodeURIComponent(pair)}/${encodeURIComponent(from)}/${amountInUnits.toString()}`,
  );
  const outUnits = BigInt(quote.amount_out ?? "0");
  if (outUnits <= 0n) throw new Error("Quote swap nol/kosong dari node — swap dibatalkan.");
  return { pair, from, to, amountInUnits, outUnits, at: Date.now(), priceImpact: quote.price_impact || "-" };
}

async function updateSwapQuote() {
  const { from, to } = swapLegSymbols();
  const pair = state.swapPair;
  const rawInput = $("swapAmountIn").value.trim();
  // Invalidate immediately: a quote for a previous amount/pair must
  // never be executable while a new one is in flight (batch 49).
  state.lastQuote = null;
  const seq = ++state.quoteSeq;
  if (!rawInput) {
    $("swapAmountOut").value = "";
    $("swapImpactLabel").textContent = "-";
    $("swapMinOutLabel").textContent = "-";
    return;
  }
  try {
    const amountInUnits = parseDecimalUnits(rawInput, ASSETS[from].decimals);
    if (amountInUnits <= 0n) return;
    const slipBps = parseSlippageBps($("swapSlippage").value || "0.005");
    const quote = await fetchSwapQuote(pair, from, to, amountInUnits);
    if (seq !== state.quoteSeq) return; // superseded by a newer input
    state.lastQuote = quote;
    $("swapAmountOut").value = formatDecimalUnits(quote.outUnits, ASSETS[to].decimals, 6);
    $("swapImpactLabel").textContent = quote.priceImpact;
    const minOut = minAmountOut(quote.outUnits, slipBps);
    $("swapMinOutLabel").textContent = `${formatDecimalUnits(minOut, ASSETS[to].decimals, 6)} ${to}`;
  } catch (err) {
    if (seq !== state.quoteSeq) return;
    $("swapAmountOut").value = "0";
    $("swapImpactLabel").textContent = err.message;
    $("swapMinOutLabel").textContent = "-";
    state.lastQuote = null;
  }
}

// ---------------------------------------------------------------- Actions

async function onSendTx(e) {
  e.preventDefault();
  if (state.nativeSendBusy) return;
  state.nativeSendBusy = true;
  const notice = $("sendTxResult");
  hideNotice(notice);
  const submitBtn = $("sendTxSubmit");
  try {
    if (!state.unlocked) throw new Error("Unlock wallet dulu untuk mengirim.");
    const signer = state.unlocked;
    const endpoint = state.rpcUrl;
    const apiKey = state.rpcApiKey;
    const to = $("sendTo").value.trim();
    const memo = $("sendMemo").value;
    const check = validateSendForm({
      to,
      amount: $("sendAmount").value,
      fee: $("sendFee").value,
      balanceUnits: state.balances.ZRAX,
    });
    if (!check.ok) throw new Error(check.errors.join(" "));
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Menandatangani & mengirim…";
    }
    addressToBytes(to);
    await assertVerifiedChainId();
    const chainId = state.chainId;
    const assertContext = () => {
      if (state.unlocked !== signer || state.rpcUrl !== endpoint || state.rpcApiKey !== apiKey || state.chainId !== chainId || !state.chainIdVerified || state.chainChangePending) throw new Error("Wallet atau jaringan berubah; periksa dan ulangi.");
    };
    assertContext();
    const amountUnits = check.amountUnits;
    const feeUnits = check.feeUnits;
    if (!window.confirm(`Kirim ${formatDecimalUnits(amountUnits, 12, 12)} ZRAX ke ${to}?\nFee: ${feeUnits} base units · Chain ID ${chainId}`)) return;
    const seq = await rpcJsonRpc("nusa_getSequence", [signer.address]);
    assertContext();
    if (!(typeof seq === "number" || (typeof seq === "string" && /^\d+$/.test(seq))) || !Number.isSafeInteger(Number(seq)) || Number(seq) < 0) throw new Error("Sequence node tidak valid; pengiriman dibatalkan.");
    const signed = await buildSignedTx(signer, {
      to,
      amount: amountUnits,
      fee: feeUnits,
      sequence: Number(seq),
      memo,
      chainId,
    });
    assertContext();
    const txHash = await rpcJsonRpc("nusa_sendRawTx", [signed.raw]);
    if (typeof txHash !== "string" || !txHash.trim()) throw new Error("Node tidak mengembalikan hash; periksa riwayat sebelum mencoba lagi.");
    showNotice(notice, `Diajukan ke node (belum finalized). Hash: ${txHash}`, "ok");
    recordActivity({
      kind: "send",
      label: `Diajukan ${formatDecimalUnits(amountUnits, 12, 12)} ZRAX ke ${shortAddr(to)}`,
      address: signer.address,
      hash: String(txHash ?? ""),
    });
    await refreshBalances();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  } finally {
    state.nativeSendBusy = false;
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = "Sign & Send ZRAX";
    }
  }
}

async function onClaimFaucet() {
  const notice = $("ubiFaucetResult");
  hideNotice(notice);
  try {
    await assertVerifiedChainId();
    if (isMainnetNetwork(state.chainId, state.networkName)) {
      throw new Error("Testnet Faucet is disabled on Mainnet (nusa-mainnet-1).");
    }
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    const res = await rpcJsonRpc("nusa_faucet", [state.unlocked.address]);
    showNotice(
      notice,
      `Faucet credited ${formatDecimalUnits(res.amount || "0", 12)} ZRAX! New balance: ${formatDecimalUnits(res.balance || "0", 12)} ZRAX`,
      "ok",
    );
    await refreshBalances();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onClaimUbi() {
  const notice = $("ubiFaucetResult");
  if (state.ubiClaimBusy) return;
  state.ubiClaimBusy = true;
  updateUbiClaimButton();
  try {
    const signer = state.unlocked;
    const endpoint = state.rpcUrl;
    if (!signer || state.ubiUrl !== endpoint) throw new Error("Unlock wallet dan gunakan endpoint UBI sama dengan RPC.");
    await assertVerifiedChainId();
    const chainId = state.chainId;
    const status = await rpcGet(`/ubi/status/${encodeURIComponent(signer.address)}`);
    if (state.unlocked !== signer || state.rpcUrl !== endpoint || state.ubiUrl !== endpoint ||
        state.chainId !== chainId || !canClaimRegisteredUbi(status, signer.address)) {
      throw new Error("Alamat belum terverifikasi/eligible, atau wallet/jaringan berubah.");
    }
    if (!window.confirm(`Ajukan klaim UBI untuk ${signer.address} di chain ID ${chainId}? Jumlah diputuskan oleh protokol; tidak dijamin.`)) return;
    const result = await signedPost(endpoint, "/ubi/claim", JSON.stringify({ address: signer.address }));
    const hash = result.transaction_hash || result.tx_hash || result.hash || "";
    showNotice(notice, `Klaim diajukan ke node; periksa status on-chain sebelum mengulang. ${hash ? "Hash: " + hash : ""}`, "ok");
    await refreshAll();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  } finally {
    state.ubiClaimBusy = false;
    updateUbiClaimButton();
  }
}

async function onExecuteSwap() {
  const notice = $("swapResult");
  hideNotice(notice);
  try {
    if (!state.unlocked) throw new Error("Unlock your wallet first");
    await assertVerifiedChainId();
    const { from, to } = swapLegSymbols();
    const pair = state.swapPair;
    const amountInUnits = parseDecimalUnits($("swapAmountIn").value.trim(), ASSETS[from].decimals);
    if (amountInUnits <= 0n) throw new Error("Enter positive amount");
    const slipBps = parseSlippageBps($("swapSlippage").value || "0.005");
    // Batch 49 quote guard: never execute on a missing/stale/mismatched
    // cached quote (the old code fell back to min_amount_out=1, i.e.
    // effectively no slippage protection). Always re-quote fresh; if a
    // displayed quote exists for this exact input and the fresh quote
    // moved beyond the slippage tolerance, abort for re-confirmation
    // instead of silently accepting the worse price.
    const displayed = quoteMatches(state.lastQuote, { pair, from, to, amountInUnits })
      ? state.lastQuote : null;
    const fresh = await fetchSwapQuote(pair, from, to, amountInUnits);
    if (displayed && fresh.outUnits < minAmountOut(displayed.outUnits, slipBps)) {
      state.lastQuote = fresh;
      $("swapAmountOut").value = formatDecimalUnits(fresh.outUnits, ASSETS[to].decimals, 6);
      throw new Error(
        "Harga bergerak melebihi toleransi slippage sejak quote ditampilkan. " +
          "Quote diperbarui — periksa jumlah diterima lalu klik Execute lagi.",
      );
    }
    state.lastQuote = fresh;
    const minOut = minAmountOut(fresh.outUnits, slipBps);

    const body = jsonWithBigU128(
      {
        pool_id: pair,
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
    state.lastQuote = null;
    recordActivity({
      kind: "swap",
      label: `Swap ${formatDecimalUnits(res.amount_in, ASSETS[from].decimals)} ${from} → ${formatDecimalUnits(res.amount_out, outDec)} ${res.token_out}`,
    });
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
      nusa_amount: asset === "ZRAX" ? collUnits.toString() : "0",
      collateral_asset: asset,
      collateral_amount: collUnits.toString(),
    });
    const res = await signedPost(state.rpcUrl, "/stablecoin/mint", payload);
    showNotice(
      notice,
      `Minted ${formatDecimalUnits(res.nusd_minted || "0", 12)} ZRAXD against ${asset} collateral (CR ${(Number(res.collateral_ratio || 1.5) * 100).toFixed(0)}%)`,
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
      `Burned ${formatDecimalUnits(res.nusd_burned || "0", 12)} ZRAXD · Returned ${res.collateral_returned} ${res.collateral_asset}`,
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
    $("vaultEstMintLabel").textContent = "0 ZRAXD";
    return;
  }
  $("vaultEstMintLabel").textContent = `${(val / ratio).toFixed(4)} ZRAXD`;
}


// ---------------------------------------------------------------- Ethereum Wallet UI

function updateEthWalletStatus() {
  const el = $("ethWalletStatus");
  if (!el) return;
  el.textContent = injectedProvider()
    ? "Injected wallet terdeteksi (window.ethereum)."
    : "Injected wallet belum terdeteksi — Add Network & kirim Ethereum butuh MetaMask/Trust/Rabby.";
}

/**
 * Show eth_getBalance for the connected injected account, or for the
 * unlocked local account's eth-form address. A failed fetch shows "—"
 * (unknown), never a fake zero.
 */
async function refreshEthBalance() {
  const addrEl = $("ethAddressText");
  const balEl = $("ethBalanceValue");
  if (!addrEl || !balEl) return;
  const address =
    state.ethAccount ||
    (state.unlocked ? ethAddressFromNativeAddress(state.unlocked.address) : null);
  if (!address) {
    addrEl.textContent = "— (hubungkan injected wallet atau unlock wallet lokal)";
    balEl.textContent = "—";
    return;
  }
  addrEl.textContent = state.ethAccount
    ? `${address} (injected wallet)`
    : `${address} (bentuk eth dari akun lokal ${state.unlocked.address})`;
  try {
    const result = await rpcJsonRpc("eth_getBalance", [address, "latest"]);
    balEl.textContent = `${formatEthBalanceWei(parseEthBalanceWei(result))} ZRAX`;
    balEl.title = "";
  } catch (err) {
    balEl.textContent = "—";
    balEl.title = `Saldo eth gagal dimuat: ${err.message || err}`;
  }
}

async function onAddEthChain() {
  const notice = $("ethNotice");
  hideNotice(notice);
  try {
    const chainId = Number($("ethNetworkSelect").value);
    const params = buildAddEthereumChainParams({
      chainId,
      rpcUrl: $("ethRpcUrlInput").value,
    });
    const added = await addZaraXToInjectedWallet(injectedProvider(), params);
    showNotice(
      notice,
      `Permintaan Add Network terkirim ke injected wallet: ${params[0].chainName} (${added}, RPC ${params[0].rpcUrls[0]}). ` +
        `Wallet eksternal yang memutuskan menerima/menolak; endpoint RPC itu tidak diverifikasi live oleh halaman ini.`,
      "ok",
    );
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onConnectEthWallet() {
  const notice = $("ethNotice");
  hideNotice(notice);
  try {
    const provider = injectedProvider();
    if (!provider || typeof provider.request !== "function") {
      throw new Error(NO_INJECTED_WALLET_REASON);
    }
    const accounts = await provider.request({ method: "eth_requestAccounts" });
    const account = Array.isArray(accounts) ? accounts[0] : null;
    if (!account) throw new Error("Injected wallet tidak memberikan akun apa pun.");
    state.ethAccount = normalizeEthAddress(account);
    updateEthWalletStatus();
    await refreshEthBalance();
    showNotice(notice, `Injected wallet terhubung: ${state.ethAccount}`, "ok");
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
}

async function onSendEth(e) {
  e.preventDefault();
  const notice = $("ethNotice");
  hideNotice(notice);
  try {
    // Retain existing chain-id verification: the node must report a known
    // ZaraX chain before anything is signed, and the injected wallet must
    // be on that same chain (checked inside sendEthViaInjectedWallet).
    await assertVerifiedChainId();
    if (!state.ethAccount) {
      throw new Error(
        "Hubungkan injected wallet dulu (Connect) — " + ETH_LOCAL_SIGNING_DISABLED_REASON,
      );
    }
    const txParams = buildEthSendTransactionParams({
      from: state.ethAccount,
      to: $("ethSendTo").value,
      amountNusa: $("ethSendAmount").value,
    });
    const txHash = await sendEthViaInjectedWallet(injectedProvider(), {
      expectedChainId: state.chainId,
      txParams,
    });
    showNotice(notice, `Tx Ethereum terkirim via injected wallet! Hash: ${txHash}`, "ok");
    recordActivity({
      kind: "eth-send",
      label: `Kirim ${$("ethSendAmount").value} ZRAX via injected wallet ke ${shortAddr($("ethSendTo").value.trim())}`,
      hash: String(txHash ?? ""),
      address: state.ethAccount || currentReceiveAddress(),
    });
    await refreshEthBalance();
  } catch (err) {
    showNotice(notice, err.message || String(err), "err");
  }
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
      for (const b of document.querySelectorAll(".tab-btn")) {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", String(b === btn));
      }
      for (const p of document.querySelectorAll(".tab-panel")) {
        p.classList.toggle("hidden", p.id !== `tab-${target}`);
      }
      if (target === "airdrop") refreshAirdropTab();
      if (target === "wallet") {
        renderReceive();
        renderLocalActivity();
      }
    });
  }

  $("discoverAirdropBtn")?.addEventListener("click", () => document.querySelector('.tab-btn[data-tab="airdrop"]')?.click());
  $("quickSwapBtn")?.addEventListener("click", () => document.querySelector('.tab-btn[data-tab="swap"]')?.click());

  // Receive / history (batch 82)
  $("copyReceiveBtn")?.addEventListener("click", async () => {
    const addr = currentReceiveAddress();
    if (!addr) return;
    try {
      await navigator.clipboard.writeText(addr);
      showNotice($("globalNotice"), `Alamat terima disalin: ${addr}`, "ok");
    } catch { showNotice($("globalNotice"), "Clipboard tidak tersedia. Salin alamat secara manual.", "err"); }
  });
  $("refreshHistoryBtn")?.addEventListener("click", refreshOnchainHistory);
  $("clearActivityBtn")?.addEventListener("click", () => {
    try {
      localStorage.removeItem(ACTIVITY_STORAGE_KEY);
    } catch {
      // ignore
    }
    renderLocalActivity();
  });
  renderReceive();
  renderLocalActivity();
  refreshOnchainHistory();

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
    const addr = state.unlocked.address;
    try {
      await navigator.clipboard.writeText(addr);
      showNotice($("globalNotice"), `Copied ${addr} to clipboard`, "ok");
    } catch { showNotice($("globalNotice"), "Clipboard tidak tersedia. Salin alamat secara manual.", "err"); }
  });
  $("walletToggleBtn").addEventListener("click", () => {
    if (state.unlocked) {
      state.unlocked = null;
      updateWalletChrome();
      refreshBalances();
      refreshEthBalance();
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
  $("modalCloseBtn").addEventListener("click", () => closeModal());
  $("mnemonicAck").addEventListener("change", () => {
    $("mnemonicDoneBtn").disabled = !$("mnemonicAck").checked;
    $("modalCloseBtn").disabled = !$("mnemonicAck").checked;
  });
  $("mnemonicDoneBtn").addEventListener("click", async () => {
    if (!$("mnemonicAck").checked) return;
    closeModal(); // clears the phrase from the DOM
    await refreshAll();
  });
  $("modalConfirmWalletBtn").addEventListener("click", handleWalletModalConfirm);
  $("modalDeleteKeystoreBtn").addEventListener("click", () => {
    if (state.modalBusy || !state.keystore) return;
    if (window.prompt("Pastikan backup dan password sudah disimpan. Reset menghapus satu-satunya keystore lokal. Ketik RESET untuk melanjutkan.") !== "RESET") return;
    localStorage.removeItem(KEYSTORE_STORAGE_KEY);
    state.keystore = null;
    state.unlocked = null;
    updateWalletChrome();
    refreshBalances();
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
    const explorerRaw = $("explorerApiUrlInput")?.value ?? "";
    const explorer = explorerRaw.trim() === "" ? "" : sanitizeSafeOrigin(explorerRaw);
    if (!rpc || !ubi || explorer === null) {
      showNotice($("modalNotice"), "Endpoints must be relative (/...), localhost/LAN http://, or public https:// (API explorer boleh dikosongkan)", "err");
      return;
    }
    state.chainIdVerified = false;
    state.nodeChainId = null;
    state.ubiClaimStatus = null;
    updateUbiClaimButton();
    state.rpcUrl = rpc;
    state.ubiUrl = ubi;
    state.explorerApiUrl = explorer;
    state.rpcApiKey = $("rpcApiKeyInput").value.trim();
    saveSettings();
    updateNetworkUI();
    closeModal();
    await refreshAll();
  });

  // Actions
  $("sendTxForm").addEventListener("submit", onSendTx);
  updateEthWalletStatus();
  $("addEthChainBtn").addEventListener("click", onAddEthChain);
  $("connectEthBtn").addEventListener("click", onConnectEthWallet);
  $("refreshEthBalanceBtn").addEventListener("click", refreshEthBalance);
  $("ethSendForm").addEventListener("submit", onSendEth);
  updateUbiClaimButton();
  $("claimUbiBtn").title = "Hanya akun yang telah diverifikasi operator dan eligible menurut node yang sama.";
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
