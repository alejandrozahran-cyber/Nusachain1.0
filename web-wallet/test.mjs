import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as cliLib from "../wallet-app/lib.mjs";
import * as webCryptoMod from "./crypto.js";
import {
  DEFAULT_RPC_URL,
  DEFAULT_UBI_URL,
  MAINNET_CHAIN_ID,
  TESTNET_CHAIN_ID,
  ETH_LOCAL_SIGNING_DISABLED_REASON,
  NO_INJECTED_WALLET_REASON,
  UBI_CLAIM_DISABLED_REASON,
  addZaraXToInjectedWallet,
  assertEthChainIdMatches,
  balanceStateFromSettled,
  buildAddEthereumChainParams,
  buildEthSendTransactionParams,
  ethAddressFromNativeAddress,
  formatEthBalanceWei,
  hexQuantity,
  parseEthBalanceWei,
  recipientToEthAddress,
  sendEthViaInjectedWallet,
  evaluateNodeChainId,
  formatBalanceState,
  isMainnetNetwork,
  parseNodeChainId,
  sanitizeSafeOrigin,
  resolveStoredEndpoint,
  parseSlippageBps,
  minAmountOut,
  quoteMatches,
  chainChangePending,
  LEGACY_DEFAULT_RPC_URL,
  NO_PUBLIC_RPC_NOTICE,
  AIRDROP_NOT_OPEN_REASON,
  validateSendForm,
  appendActivity,
  sanitizeActivityEntry,
  historyPage,
  ubiStatusText,
  canClaimRegisteredUbi,
} from "./app.js";
import { qrMatrix, QR_MAX_PAYLOAD_BYTES } from "./qr.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

describe("web-wallet/crypto.js compatibility with wallet-app/lib.mjs", () => {
  it("matches BLAKE3 digest, standard nusa1... address, and v4 ML-DSA hybrid PQ address byte-for-byte", async () => {
    // Empty and multi-chunk (>1024 bytes) BLAKE3 parity
    for (const input of [new Uint8Array(0), Buffer.from("nusa-chain-web-wallet"), Buffer.alloc(2500, 0x42)]) {
      const a = Buffer.from(webCryptoMod.blake3(input)).toString("hex");
      const b = cliLib.blake3(input).toString("hex");
      assert.equal(a, b);
    }

    for (const seedByte of [1, 7, 42, 99]) {
      const seed = Buffer.alloc(32, seedByte);
      const cliKp = cliLib.keypairFromSeed(seed);
      const webKp = await webCryptoMod.keypairFromSeed(seed);
      assert.equal(webKp.address, cliKp.address);
      assert.equal(webKp.publicKeyHex, "0x" + cliKp.publicKeyBytes.toString("hex"));

      const fakePqPub = Buffer.alloc(1312, seedByte ^ 0x5a);
      assert.equal(
        webCryptoMod.addressFromHybridPubkeys(webKp.publicKeyBytes, fakePqPub),
        cliLib.addressFromHybridPubkeys(cliKp.publicKeyBytes, fakePqPub),
      );
    }
  });

  it("produces identical NusaTxV1 raw bytes and tx hash as wallet-app/lib.mjs", async () => {
    const senderSeed = Buffer.alloc(32, 11);
    const destSeed = Buffer.alloc(32, 22);
    const cliSender = cliLib.keypairFromSeed(senderSeed);
    const webSender = await webCryptoMod.keypairFromSeed(senderSeed);
    const destAddr = cliLib.keypairFromSeed(destSeed).address;

    const cliTx = cliLib.buildSignedTx(cliSender, {
      to: destAddr,
      amount: 123_456_789_000_000n,
      fee: 100n,
      sequence: 7,
      memo: "hello cyber rose",
      chainId: 1313376900,
    });
    const webTx = await webCryptoMod.buildSignedTx(webSender, {
      to: destAddr,
      amount: 123_456_789_000_000n,
      fee: 100n,
      sequence: 7,
      memo: "hello cyber rose",
      chainId: 1313376900,
    });

    assert.equal(webTx.from, cliTx.from);
    assert.equal(webTx.hash, cliTx.hash);
    assert.equal(webTx.raw, cliTx.raw);
  });

  it("produces identical v2 canonical module payload and x-nusa-* headers", async () => {
    const seed = Buffer.alloc(32, 15);
    const cliKp = cliLib.keypairFromSeed(seed);
    const webKp = await webCryptoMod.keypairFromSeed(seed);

    const pathStr = "/dex/swap";
    const body = JSON.stringify({ pool_id: "ZRAX-USDC", trader: cliKp.address, token_in: "ZRAX", amount_in: 1000, min_amount_out: 1 });
    const nonce = 987654321;
    const timestamp = 1765612000;
    const chainId = 1313376900;

    const cliPayload = cliLib.canonicalModulePayload("POST", pathStr, body, nonce, timestamp, chainId);
    const webPayload = await webCryptoMod.canonicalModulePayload("POST", pathStr, body, nonce, timestamp, chainId);
    assert.equal(webPayload, cliPayload);

    const cliHeaders = cliLib.signedModuleHeaders(cliKp, pathStr, body, nonce, timestamp, { chainId });
    const webHeaders = await webCryptoMod.signedModuleHeaders(webKp, pathStr, body, nonce, timestamp, { chainId });

    assert.equal(webHeaders["x-nusa-signer"], cliHeaders["x-nusa-signer"]);
    assert.equal(webHeaders["x-nusa-pubkey"], cliHeaders["x-nusa-pubkey"]);
    assert.equal(webHeaders["x-nusa-nonce"], cliHeaders["x-nusa-nonce"]);
    assert.equal(webHeaders["x-nusa-timestamp"], cliHeaders["x-nusa-timestamp"]);
    assert.equal(webHeaders["x-nusa-chain-id"], cliHeaders["x-nusa-chain-id"]);
    assert.equal(webHeaders["x-nusa-signature"], cliHeaders["x-nusa-signature"]);

    // Verify /ubi/claim v2 headers parity with wallet-app/lib.mjs
    const ubiBody = JSON.stringify({ address: cliKp.address, human_id: "wid-1", provider: "worldid", proof_id: "wid-1" });
    const cliUbiHdrs = cliLib.signedModuleHeaders(cliKp, "/ubi/claim", ubiBody, nonce, timestamp, { chainId });
    const webUbiHdrs = await webCryptoMod.signedModuleHeaders(webKp, "/ubi/claim", ubiBody, nonce, timestamp, { chainId });
    assert.equal(webUbiHdrs["x-nusa-signature"], cliUbiHdrs["x-nusa-signature"]);
  });

  it("encrypts and decrypts browser keystore with PBKDF2 + AES-GCM and rejects tampering", async () => {
    const pqHex = "0x" + "aa".repeat(1312);
    const { keystore, keypair } = await webCryptoMod.createEncryptedWallet("super-secret-pass", {
      pqPubkeyHex: pqHex,
    });
    assert.equal(keystore.format, "nusa-web-keystore-v1");
    assert.equal(keystore.kdf.name, "PBKDF2");
    assert.equal(keystore.cipher.name, "AES-GCM");
    assert.ok(keystore.hybrid_address.startsWith("nusa1"));
    assert.equal(keypair.hybridAddress, keystore.hybrid_address);

    const decrypted = await webCryptoMod.decryptKeystore(keystore, "super-secret-pass");
    assert.equal(decrypted.address, keypair.address);
    assert.equal(decrypted.publicKeyHex, keypair.publicKeyHex);
    assert.equal(decrypted.privateKey.extractable, false);

    // Wrong password rejected
    await assert.rejects(() => webCryptoMod.decryptKeystore(keystore, "wrong-password"), /AES-GCM/);

    // Tampered AAD / address rejected
    const tampered = { ...keystore, address: "nusa1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4m5h4c" };
    await assert.rejects(() => webCryptoMod.decryptKeystore(tampered, "super-secret-pass"), /AES-GCM/);

    // Non-default PBKDF2 iterations in keystore JSON are honored, and hostile bounds rejected
    const seed = new Uint8Array(32).fill(9);
    const customSalt = new Uint8Array(16).fill(3);
    const customIv = new Uint8Array(12).fill(4);
    const kp9 = await webCryptoMod.keypairFromSeed(seed);
    const baseKey = await crypto.subtle.importKey("raw", new TextEncoder().encode("custom-iters-pass"), "PBKDF2", false, ["deriveKey"]);
    const aes100k = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: customSalt, iterations: 100_000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
    const aad = new TextEncoder().encode(`${kp9.address}|${kp9.publicKeyHex}`);
    const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: customIv, additionalData: aad, tagLength: 128 }, aes100k, seed);
    const customKs = {
      version: 1,
      format: "nusa-web-keystore-v1",
      address: kp9.address,
      pubkey: kp9.publicKeyHex,
      kdf: { name: "PBKDF2", hash: "SHA-256", iterations: 100_000, salt: webCryptoMod.bytesToHex(customSalt) },
      cipher: { name: "AES-GCM", iv: webCryptoMod.bytesToHex(customIv), ciphertext: webCryptoMod.bytesToBase64(new Uint8Array(ctBuf)) },
    };
    const dec100k = await webCryptoMod.decryptKeystore(customKs, "custom-iters-pass");
    assert.equal(dec100k.address, kp9.address);

    const hostileKs = { ...customKs, kdf: { ...customKs.kdf, iterations: 10_000_000 } };
    await assert.rejects(() => webCryptoMod.decryptKeystore(hostileKs, "custom-iters-pass"), /Invalid PBKDF2 parameters/);
    assert.throws(() => webCryptoMod.bech32Decode("nusa1" + "q".repeat(90)), /invalid length/);
  });

  it("enforces exact decimal parsing, safe RPC endpoint sanitization, intact SVG assets & strict CSP", () => {
    assert.equal(webCryptoMod.parseDecimalUnits("12.5", 12), 12_500_000_000_000n);
    assert.equal(webCryptoMod.parseDecimalUnits("250.123456", 6), 250_123_456n);
    assert.equal(webCryptoMod.formatDecimalUnits(12_500_000_000_000n, 12), "12.5");
    assert.equal(webCryptoMod.formatDecimalUnits(250_123_456n, 6), "250.123456");

    assert.equal(sanitizeSafeOrigin("http://127.0.0.1:8545"), "http://127.0.0.1:8545");
    assert.equal(sanitizeSafeOrigin("http://localhost:8080/"), "http://localhost:8080");
    assert.equal(sanitizeSafeOrigin("http://192.168.1.25:8545/"), "http://192.168.1.25:8545");
    assert.equal(sanitizeSafeOrigin("/rpc"), "/rpc");
    assert.equal(sanitizeSafeOrigin("https://rpc.nusachain.org/"), "https://rpc.nusachain.org");
    assert.equal(sanitizeSafeOrigin("http://evil.example.com"), null);
    assert.equal(sanitizeSafeOrigin("http://169.254.169.254"), null);
    assert.equal(sanitizeSafeOrigin("https://169.254.169.254"), null);
    assert.equal(sanitizeSafeOrigin("/rpc/../secret"), null);
    assert.equal(sanitizeSafeOrigin("javascript:alert(1)"), null);

    // Batch 26: no live public RPC exists; default is the local
    // node, and the old baked-in zahran.live default migrates.
    assert.equal(DEFAULT_RPC_URL, "http://127.0.0.1:8545");
    assert.equal(DEFAULT_UBI_URL, "http://127.0.0.1:8545");
    assert.equal(resolveStoredEndpoint(LEGACY_DEFAULT_RPC_URL), DEFAULT_RPC_URL);
    assert.equal(resolveStoredEndpoint("https://node.example.com"), "https://node.example.com");
    assert.ok(NO_PUBLIC_RPC_NOTICE.includes("Belum ada RPC publik"));

    assert.equal(isMainnetNetwork(1313376900), true);
    assert.equal(isMainnetNetwork(20260106, "testnet"), false);

    // The previously rejected logo SVGs remain absent; only the new
    // founder-provided token assets are used, locally and without a CDN.
    assert.ok(!fs.existsSync(path.join(__dirname, "assets/nusa.svg")));
    assert.ok(!fs.existsSync(path.join(__dirname, "assets/nusd.svg")));

    const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
    assert.ok(html.includes("Content-Security-Policy"));
    assert.ok(html.includes("https:"));
    assert.ok(html.includes("node lokal (belum terverifikasi)"), "initial network label must not claim a live mainnet");
    assert.ok(html.includes('id="claimFaucetBtn" disabled'));
    assert.ok(html.includes("img-src 'self' data:"));
    assert.ok(html.includes('id="rpcUrlInput" value="http://127.0.0.1:8545"'), "RPC URL must default to the local node (no live public RPC)");
    assert.ok(html.includes('id="ubiUrlInput" value="http://127.0.0.1:8545"'), "UBI URL must default to the local node");
    assert.ok(!html.includes("rpc.zahran.live"), "HTML must not claim a live zahran.live RPC");
    assert.ok(html.includes("Belum ada RPC publik"), "RPC panel must state no public RPC is live");
    assert.ok(html.includes('id="modalMnemonicPane"'), "create flow must have the mnemonic warning pane");
    assert.ok(html.includes('id="mnemonicAck"'), "mnemonic pane must require acknowledgement");
    assert.ok(html.includes("Minimum 12 karakter"), "password fields must state the 12-char minimum");
    assert.ok(!/style="/.test(html), "HTML must not contain inline style attributes");
    assert.ok(!/<script(?![^>]*src=)/.test(html), "HTML must not contain inline scripts");
    const tokenAssets = ["ZRAX", "ZRAXD", "WZRAX"].map(sym => `assets/tokens/${sym}.svg`);
    assert.deepEqual([...new Set([...html.matchAll(/<img[^>]+src="([^"]+)"/g)].map(m => m[1]))].sort(), [...tokenAssets].sort());
    for (const asset of tokenAssets) {
      const svg = fs.readFileSync(path.join(__dirname, asset), "utf8");
      assert.match(svg, /^<svg[\s>]/);
      assert.doesNotMatch(svg, /<script|<foreignObject|<!DOCTYPE|<!ENTITY|\son[a-z]+\s*=|javascript:/i);
    }
    assert.ok(!html.includes("Zarax"), "brand is ZaraX with capital X");
    assert.ok(html.includes('id="receiveQrCanvas"'), "receive QR canvas must exist");
    assert.ok(html.includes('id="localActivityList"'), "local activity history must exist");
    assert.ok(html.includes('id="onchainHistoryList"'), "on-chain history must exist");
    assert.ok(html.includes('data-tab="airdrop"'), "airdrop tab must exist");
    assert.ok(html.includes('id="balWzrax"'), "WZRAX balance card must exist");
    assert.ok(html.includes("Klaim (belum dibuka)"), "airdrop claim must be labelled not open");
    const css = fs.readFileSync(path.join(__dirname, "style.css"), "utf8");
    assert.match(css, /#f4a6c1/i);
    assert.match(css, /#d98ba8/i);
    assert.match(css, /#d6b77a/i);
    assert.match(css, /#241923/i);
    assert.doesNotMatch(css, /#ff2e93/i);
  });

  it("derives identical nusa1... addresses from 12/24-word BIP39 mnemonics and raw hex seeds as wallet-app/lib.mjs", async () => {
    // 1. Official 12-word & generated 24-word mnemonics (with whitespace/case normalization, passphrase, and account index)
    const mnemonic12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const mnemonic24 = await webCryptoMod.generateMnemonic(24);
    assert.equal(mnemonic24.split(" ").length, 24);
    assert.equal(cliLib.isValidMnemonic(mnemonic24), true);

    for (const [phrase, passphrase, account] of [
      [mnemonic12, "", 0],
      ["  ABANDON  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT ", "my-bip39-passphrase", 2],
      [mnemonic24, "", 0],
      [mnemonic24, "extra-salt", 1],
    ]) {
      const cliKp = cliLib.keypairFromMnemonic(phrase, { passphrase, account });
      const { keystore, keypair } = await webCryptoMod.importWalletFromMnemonic(phrase, "new-local-pass", {
        passphrase,
        account,
      });
      assert.equal(keypair.address, cliKp.address);
      assert.equal(keystore.address, cliKp.address);
      assert.equal(keypair.publicKeyHex, "0x" + cliKp.publicKeyBytes.toString("hex"));

      // Verify decrypted keystore derives the exact same address & non-extractable key
      const unlocked = await webCryptoMod.decryptKeystore(keystore, "new-local-pass");
      assert.equal(unlocked.address, cliKp.address);
    }

    // Invalid word & checksum mismatch rejected
    await assert.rejects(
      () => webCryptoMod.importWalletFromMnemonic("notaword abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "pass1234"),
      /BIP39 wordlist/,
    );
    await assert.rejects(
      () => webCryptoMod.importWalletFromMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon", "pass1234"),
      /checksum mismatch/,
    );

    // 2. Raw 64-char Ed25519 hex seed import parity + validation
    const rawSeedHex = "0x" + "3c".repeat(32);
    const cliRawKp = cliLib.keypairFromSeed(Buffer.from(rawSeedHex.slice(2), "hex"));
    const { keystore: hexKs, keypair: hexKp } = await webCryptoMod.importWalletFromSeedHex(rawSeedHex, "hex-local-pass");
    assert.equal(hexKp.address, cliRawKp.address);
    assert.equal(hexKs.address, cliRawKp.address);
    assert.equal(hexKs.format, "nusa-web-keystore-v1");

    await assert.rejects(() => webCryptoMod.importWalletFromSeedHex("0x1234", "pass1234"), /64 hex/);
    await assert.rejects(() => webCryptoMod.importWalletFromSeedHex("zzzz".repeat(16), "pass1234"), /64 hex/);
  });
});

describe("web-wallet honesty: chain-id verification, balance errors, UBI proof", () => {
  it("parses eth_chainId hex/decimal and only accepts known ZaraX chain ids", () => {
    assert.equal(MAINNET_CHAIN_ID, 1313376900);
    assert.equal(TESTNET_CHAIN_ID, 1313376901);
    // Node returns hex quantity (src/rpc/server.rs eth_chainId).
    assert.equal(parseNodeChainId("0x" + (1313376900).toString(16)), 1313376900);
    assert.equal(parseNodeChainId("0x" + (1313376901).toString(16)), 1313376901);
    assert.equal(parseNodeChainId("1313376900"), 1313376900);
    assert.equal(parseNodeChainId(1313376901), 1313376901);
    assert.equal(parseNodeChainId("garbage"), null);
    assert.equal(parseNodeChainId(null), null);
    assert.equal(parseNodeChainId(undefined), null);
    assert.equal(parseNodeChainId("0x"), null);

    assert.deepEqual(evaluateNodeChainId("0x" + (1313376900).toString(16)), {
      status: "ok", actual: 1313376900, networkName: "nusa-mainnet-1", error: null,
    });
    assert.equal(evaluateNodeChainId(1313376901).networkName, "nusa-testnet-1");
    const wrong = evaluateNodeChainId(1); // e.g. Ethereum mainnet node
    assert.equal(wrong.status, "mismatch");
    assert.match(wrong.error, /tidak cocok/);
    assert.equal(evaluateNodeChainId("nonsense").status, "mismatch");
    assert.equal(evaluateNodeChainId(null).actual, null);
  });

  it("distinguishes a real zero balance from a failed fetch", () => {
    const zero = balanceStateFromSettled({ status: "fulfilled", value: "0" });
    assert.deepEqual(zero, { ok: true, value: 0n, error: null });
    assert.equal(formatBalanceState(zero, 12), "0");

    const failed = balanceStateFromSettled({ status: "rejected", reason: new Error("HTTP 503") });
    assert.equal(failed.ok, false);
    assert.equal(failed.value, null);
    assert.match(failed.error, /503/);
    assert.equal(formatBalanceState(failed, 12), "—");

    // Token balance shape + invalid/missing payloads are errors, not zero.
    assert.equal(balanceStateFromSettled({ status: "fulfilled", value: { balance: "5" } }, (v) => v?.balance).value, 5n);
    assert.equal(balanceStateFromSettled({ status: "fulfilled", value: {} }, (v) => v?.balance).ok, false);
    assert.equal(balanceStateFromSettled({ status: "fulfilled", value: "not-a-number" }).ok, false);
    assert.equal(balanceStateFromSettled({ status: "fulfilled", value: "-3" }).ok, false);
  });

  it("never submits a fake UBI proof; claim path requires registered eligibility", () => {
    const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
    assert.doesNotMatch(appJs, /proof_id|human_id/);
    assert.match(appJs, /signedPost\(endpoint, "\/ubi\/claim", JSON.stringify\(\{ address: signer.address \}\)\)/);
    assert.match(UBI_CLAIM_DISABLED_REASON, /verifikasi manusia eksternal\/operator/);
    assert.match(UBI_CLAIM_DISABLED_REASON, /alamat sendiri bukan proof/);

    const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
    assert.match(html, /id="claimUbiBtn" disabled/);
    assert.doesNotMatch(html, /id="ubiHumanId"/);
    assert.match(html, /Klaim UBI terdaftar/);
    // Balance/chain error surfaces exist and start unknown, not zero.
    assert.ok(html.includes('id="chainIdNotice"'));
    assert.ok(html.includes('id="balanceNotice"'));
    assert.ok(html.includes('id="balNusa">—<'));
  });
});

describe("web-wallet Ethereum compatibility: EIP-3085, eth_getBalance, eth_sendTransaction", () => {
  it("builds exact EIP-3085 params for mainnet/testnet from a user-entered RPC URL", () => {
    assert.deepEqual(
      buildAddEthereumChainParams({ chainId: 1313376900, rpcUrl: "https://rpc.example.org/" }),
      [{
        chainId: "0x4e488a84",
        chainName: "ZaraX Mainnet",
        nativeCurrency: { name: "ZRAX", symbol: "ZRAX", decimals: 18 },
        rpcUrls: ["https://rpc.example.org"],
      }],
    );
    assert.deepEqual(
      buildAddEthereumChainParams({
        chainId: "0x4e488a85",
        rpcUrl: "http://127.0.0.1:8545",
        blockExplorerUrl: "https://explorer.example.org/",
      }),
      [{
        chainId: "0x4e488a85",
        chainName: "ZaraX Testnet",
        nativeCurrency: { name: "ZRAX", symbol: "ZRAX", decimals: 18 },
        rpcUrls: ["http://127.0.0.1:8545"],
        blockExplorerUrls: ["https://explorer.example.org"],
      }],
    );
    // No guessed/fake live RPC: missing, relative, or unsafe URLs are refused.
    assert.throws(() => buildAddEthereumChainParams({ chainId: 1313376900 }), /RPC URL wajib diisi manual/);
    assert.throws(() => buildAddEthereumChainParams({ chainId: 1313376900, rpcUrl: "" }), /RPC URL wajib/);
    assert.throws(() => buildAddEthereumChainParams({ chainId: 1313376900, rpcUrl: "/rpc" }), /RPC URL wajib/);
    assert.throws(() => buildAddEthereumChainParams({ chainId: 1313376900, rpcUrl: "http://evil.example.com" }), /RPC URL wajib/);
    // Unknown chains are never offered to an external wallet.
    assert.throws(() => buildAddEthereumChainParams({ chainId: 1, rpcUrl: "https://rpc.example.org" }), /bukan jaringan ZaraX/);
  });

  it("adds the chain via the injected wallet, or errors honestly without one", async () => {
    const calls = [];
    const provider = { request: async (req) => { calls.push(req); return null; } };
    const params = buildAddEthereumChainParams({ chainId: 1313376901, rpcUrl: "https://rpc.example.org" });
    assert.equal(await addZaraXToInjectedWallet(provider, params), "0x4e488a85");
    assert.deepEqual(calls, [{ method: "wallet_addEthereumChain", params }]);

    await assert.rejects(() => addZaraXToInjectedWallet(undefined, params), /window\.ethereum kosong/);
    await assert.rejects(() => sendEthViaInjectedWallet(null, { expectedChainId: 1313376900, txParams: {} }), /window\.ethereum kosong/);
    assert.match(NO_INJECTED_WALLET_REASON, /MetaMask, Trust Wallet, atau Rabby/);
    assert.match(ETH_LOCAL_SIGNING_DISABLED_REASON, /secp256k1/);
  });

  it("parses eth_getBalance wei exactly and rejects garbage instead of showing zero", () => {
    assert.equal(parseEthBalanceWei("0x0"), 0n);
    assert.equal(parseEthBalanceWei("0xde0b6b3a7640000"), 1_000_000_000_000_000_000n); // 1 ZRAX
    assert.equal(formatEthBalanceWei(1_000_000_000_000_000_000n), "1");
    assert.equal(formatEthBalanceWei(1_500_000_000_000_000_000n), "1.5");
    assert.equal(formatEthBalanceWei(0n), "0");
    for (const bad of ["", "0x", "123", "-1", null, undefined, 5, {}]) {
      assert.throws(() => parseEthBalanceWei(bad), /eth_getBalance tidak valid/);
    }
  });

  it("derives the eth-form address from the same 20 account bytes as nusa1", () => {
    const pub = Buffer.alloc(32, 7);
    const native = webCryptoMod.addressFromPubkey(pub);
    const expected = "0x" + Buffer.from(webCryptoMod.blake3(pub).subarray(0, 20)).toString("hex");
    assert.equal(ethAddressFromNativeAddress(native), expected);
    assert.equal(recipientToEthAddress(native), expected);
    assert.equal(recipientToEthAddress(expected.toUpperCase().replace("0X", "0x")), expected);
    assert.throws(() => recipientToEthAddress("0x1234"), /bech32|invalid/);
    assert.throws(() => recipientToEthAddress("nusa1qqqq"), /bech32|invalid|checksum/);
  });

  it("builds exact eth_sendTransaction payloads at native precision", () => {
    const from = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
    const to = "0x000000000000000000000000000000000000dEaD";
    assert.deepEqual(buildEthSendTransactionParams({ from, to, amountNusa: "1.5" }), {
      from: from.toLowerCase(),
      to: to.toLowerCase(),
      value: "0x14d1120d7b160000", // 1.5 * 10^18 wei
      gas: "0x5208", // 21000, node ETH_TRANSFER_GAS
    });
    // Smallest native unit (10^-12 ZRAX) scales to exactly 10^6 wei.
    assert.equal(
      buildEthSendTransactionParams({ from, to, amountNusa: "0.000000000001" }).value,
      hexQuantity(1_000_000n),
    );
    assert.throws(() => buildEthSendTransactionParams({ from, to, amountNusa: "0" }), /lebih dari 0/);
    assert.throws(() => buildEthSendTransactionParams({ from, to, amountNusa: "0.0000000000001" }), /decimal places/);
    assert.throws(() => buildEthSendTransactionParams({ from: "0x123", to, amountNusa: "1" }), /tidak valid/);
    assert.throws(() => buildEthSendTransactionParams({ from, to: "hello", amountNusa: "1" }), /bech32|invalid/);
  });

  it("refuses to send on chain-id mismatch and never requests a signature", async () => {
    const txParams = buildEthSendTransactionParams({
      from: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
      to: "0x000000000000000000000000000000000000dead",
      amountNusa: "2",
    });
    // Injected wallet on Ethereum mainnet (0x1) vs expected ZaraX mainnet.
    const wrongChainCalls = [];
    const wrongChain = {
      request: async (req) => { wrongChainCalls.push(req.method); return req.method === "eth_chainId" ? "0x1" : "0xhash"; },
    };
    await assert.rejects(
      () => sendEthViaInjectedWallet(wrongChain, { expectedChainId: 1313376900, txParams }),
      /chain ID 1, bukan 1313376900.*dibatalkan/s,
    );
    assert.deepEqual(wrongChainCalls, ["eth_chainId"]); // no eth_sendTransaction

    // Testnet wallet vs mainnet expectation is likewise refused.
    assert.throws(() => assertEthChainIdMatches("0x4e488a85", 1313376900), /dibatalkan/);
    assert.throws(() => assertEthChainIdMatches("garbage", 1313376900), /tidak dapat dibaca/);
    assert.equal(assertEthChainIdMatches("0x4e488a84", 1313376900), 1313376900);

    // Matching chain: exactly one eth_sendTransaction with the built payload.
    const okCalls = [];
    const ok = {
      request: async (req) => {
        okCalls.push(req);
        return req.method === "eth_chainId" ? "0x4e488a84" : "0xabc123";
      },
    };
    assert.equal(await sendEthViaInjectedWallet(ok, { expectedChainId: 1313376900, txParams }), "0xabc123");
    assert.deepEqual(okCalls, [
      { method: "eth_chainId" },
      { method: "eth_sendTransaction", params: [txParams] },
    ]);
  });

  it("ships the Add Network / eth UI with honest disabled local signing", () => {
    const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
    for (const id of ["ethNetworkSelect", "ethRpcUrlInput", "addEthChainBtn", "connectEthBtn", "ethAddressText", "ethBalanceValue", "ethSendForm", "ethNotice"]) {
      assert.ok(html.includes(`id="${id}"`), `missing #${id}`);
    }
    assert.ok(html.includes("0x4e488a84") && html.includes("0x4e488a85"));
    assert.match(html, /tidak ada RPC publik bawaan yang diklaim live/);
    assert.match(html, /Kirim gaya-Ethereum dari keystore lokal dinonaktifkan/);
    assert.ok(html.includes('id="ethBalanceValue">—<'), "eth balance starts unknown, not zero");

    const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
    assert.match(appJs, /wallet_addEthereumChain/);
    assert.match(appJs, /eth_getBalance/);
    assert.match(appJs, /eth_sendTransaction/);
    // Send path retains node chain-id verification before signing.
    const sendFn = appJs.slice(appJs.indexOf("async function onSendEth"));
    assert.ok(sendFn.indexOf("await assertVerifiedChainId()") < sendFn.indexOf("await sendEthViaInjectedWallet("));
  });
});


describe("batch 26 keystore password + mnemonic create flow", () => {
  it("rejects new keystores under 12 chars, still decrypts legacy short-password keystores", async () => {
    await assert.rejects(
      () => webCryptoMod.createEncryptedWallet("short-pass"),
      /minimal 12 karakter/,
    );
    await assert.rejects(
      () => webCryptoMod.importWalletFromSeedHex("0x" + "3c".repeat(32), "short-pass"),
      /minimal 12 karakter/,
    );
    // Legacy keystore crafted with a 4-char password (pre-batch-26
    // minimum) must still decrypt — no lockout.
    const seed = new Uint8Array(32).fill(7);
    const kp = await webCryptoMod.keypairFromSeed(seed);
    const salt = new Uint8Array(16).fill(5);
    const iv = new Uint8Array(12).fill(6);
    const baseKey = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode("abcd"), "PBKDF2", false, ["deriveKey"]);
    const aes = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: 310_000, hash: "SHA-256" },
      baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const aad = new TextEncoder().encode(`${kp.address}|${kp.publicKeyHex}`);
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, aes, seed);
    const legacyKs = {
      version: 1, format: "nusa-web-keystore-v1",
      address: kp.address, pubkey: kp.publicKeyHex,
      kdf: { name: "PBKDF2", hash: "SHA-256", iterations: 310_000,
             salt: webCryptoMod.bytesToHex(salt) },
      cipher: { name: "AES-GCM", iv: webCryptoMod.bytesToHex(iv),
                ciphertext: webCryptoMod.bytesToBase64(new Uint8Array(ct)) },
    };
    const unlocked = await webCryptoMod.decryptKeystore(legacyKs, "abcd");
    assert.equal(unlocked.address, kp.address);
  });

  it("create returns a 24-word mnemonic that recovers the same address, never stored in keystore", async () => {
    const { keystore, keypair, mnemonic } =
      await webCryptoMod.createEncryptedWallet("a-long-enough-password");
    assert.equal(mnemonic.split(" ").length, 24);
    assert.equal(cliLib.isValidMnemonic(mnemonic), true);
    assert.ok(!JSON.stringify(keystore).includes(mnemonic.split(" ")[0] + " " + mnemonic.split(" ")[1]));
    const recovered = await webCryptoMod.importWalletFromMnemonic(
      mnemonic, "another-long-password");
    assert.equal(recovered.keypair.address, keypair.address);
    assert.equal(recovered.keystore.address, keystore.address);
  });
});

describe("batch 49 swap quote + chain-change safety", () => {
  it("validates slippage and computes min-out exactly, never 1-by-default", () => {
    assert.equal(parseSlippageBps("0.005"), 50);
    assert.equal(parseSlippageBps("0"), 0);
    assert.throws(() => parseSlippageBps("-0.01"));
    assert.throws(() => parseSlippageBps("0.51"));
    assert.throws(() => parseSlippageBps("abc"));
    assert.equal(minAmountOut(10000n, 50), 9950n);
    assert.throws(() => minAmountOut(0n, 50));
    assert.throws(() => minAmountOut(1n, 5000));
  });
  it("quote only matches exact pair/direction/amount while fresh", () => {
    const q = { pair: "ZRAX-ZRAXD", from: "ZRAX", to: "ZRAXD", amountInUnits: 100n, outUnits: 90n, at: 1000 };
    assert.equal(quoteMatches(q, { pair: "ZRAX-ZRAXD", from: "ZRAX", to: "ZRAXD", amountInUnits: 100n, now: 2000 }), true);
    assert.equal(quoteMatches(q, { pair: "ZRAX-ZRAXD", from: "ZRAX", to: "ZRAXD", amountInUnits: 101n, now: 2000 }), false);
    assert.equal(quoteMatches(q, { pair: "ZRAXD-USDC", from: "ZRAX", to: "ZRAXD", amountInUnits: 100n, now: 2000 }), false);
    assert.equal(quoteMatches(q, { pair: "ZRAX-ZRAXD", from: "ZRAX", to: "ZRAXD", amountInUnits: 100n, now: 1000 + 30001 }), false);
    assert.equal(quoteMatches(null, { pair: "ZRAX-ZRAXD", from: "ZRAX", to: "ZRAXD", amountInUnits: 100n }), false);
  });
  it("chain change stays pending until confirmed; re-verify does not clear it", () => {
    const pending = chainChangePending(MAINNET_CHAIN_ID, TESTNET_CHAIN_ID, null);
    assert.deepEqual(pending, { from: MAINNET_CHAIN_ID, to: TESTNET_CHAIN_ID });
    // Next verify: previous == actual == testnet, pending must survive.
    assert.deepEqual(chainChangePending(TESTNET_CHAIN_ID, TESTNET_CHAIN_ID, pending), pending);
    // Confirmed (null) + same chain: no block.
    assert.equal(chainChangePending(TESTNET_CHAIN_ID, TESTNET_CHAIN_ID, null), null);
    // Switching back creates a fresh pending for the new target.
    assert.deepEqual(chainChangePending(TESTNET_CHAIN_ID, MAINNET_CHAIN_ID, pending),
      { from: TESTNET_CHAIN_ID, to: MAINNET_CHAIN_ID });
  });
});

describe("batch 82: QR receive, send validation, activity log, airdrop honesty", () => {
  it("qrMatrix encodes a nusa1 address as a valid version-4 QR structure", () => {
    const addr = "nusa1" + "q".repeat(38); // bech32 20-byte payload = 43 chars
    assert.equal(addr.length, 43);
    const qr = qrMatrix(addr);
    assert.equal(qr.version, 4);
    assert.equal(qr.size, 33);
    // Finder patterns: dark corners with light ring.
    assert.equal(qr.modules[0][0], true);
    assert.equal(qr.modules[0][6], true);
    assert.equal(qr.modules[6][0], true);
    assert.equal(qr.modules[1][1], false);
    assert.equal(qr.modules[3][3], true);
    assert.equal(qr.modules[0][qr.size - 1], true);
    assert.equal(qr.modules[qr.size - 1][0], true);
    // Dark module always set.
    assert.equal(qr.modules[qr.size - 8][8], true);
    // Deterministic.
    assert.deepEqual(qrMatrix(addr).modules, qr.modules);
    // Capacity limits are explicit, never truncated.
    assert.equal(qrMatrix("x".repeat(QR_MAX_PAYLOAD_BYTES)).version, 6);
    assert.throws(() => qrMatrix("x".repeat(QR_MAX_PAYLOAD_BYTES + 1)), /melebihi kapasitas/);
    assert.throws(() => qrMatrix(""), /kosong/);
  });

  it("validateSendForm catches user mistakes before signing", () => {
    const addr = "nusa1" + "q".repeat(38);
    const ok = validateSendForm({ to: addr, amount: "10.5", fee: "1", balanceUnits: 20_000_000_000_000n });
    assert.equal(ok.ok, true);
    assert.equal(ok.amountUnits, 10_500_000_000_000n);

    assert.equal(validateSendForm({ to: "", amount: "1", fee: "1" }).ok, false);
    assert.equal(validateSendForm({ to: "0x" + "a".repeat(40), amount: "1", fee: "1" }).ok, false);
    assert.equal(validateSendForm({ to: addr, amount: "0", fee: "1" }).ok, false);
    assert.equal(validateSendForm({ to: addr, amount: "abc", fee: "1" }).ok, false);
    assert.equal(validateSendForm({ to: addr, amount: "1", fee: "-5" }).ok, false);
    const poor = validateSendForm({ to: addr, amount: "10", fee: "1", balanceUnits: 5_000_000_000_000n });
    assert.equal(poor.ok, false);
    assert.match(poor.errors.join(" "), /tidak cukup/);
    // Unknown balance (null) must not block or fabricate a check.
    assert.equal(validateSendForm({ to: addr, amount: "10", fee: "1", balanceUnits: null }).ok, true);
  });

  it("activity log sanitizes, caps, and keeps newest first", () => {
    assert.equal(sanitizeActivityEntry(null), null);
    assert.equal(sanitizeActivityEntry({ kind: "", label: "x" }), null);
    let list = [];
    for (let i = 0; i < 60; i++) {
      list = appendActivity(list, { kind: "send", label: `tx ${i}`, hash: "0xabc", at: 1000 + i });
    }
    assert.equal(list.length, 50);
    assert.equal(list[0].label, "tx 59");
    assert.equal(list[49].label, "tx 10");
    const dirty = appendActivity([{ bogus: true }], { kind: "swap", label: "ok" });
    assert.equal(dirty.length, 1);
    assert.equal(dirty[0].kind, "swap");
  });

  it("airdrop reason states not-open without promising anything", () => {
    assert.match(AIRDROP_NOT_OPEN_REASON, /belum dibuka/);
    assert.match(AIRDROP_NOT_OPEN_REASON, /2,000,000 ZRAX/);
    assert.match(AIRDROP_NOT_OPEN_REASON, /seed phrase/);
  });

  it("batch83 historyPage paginates fetched history honestly", () => {
    const items = Array.from({ length: 75 }, (_, i) => i);
    assert.equal(historyPage(items, 30).visible.length, 30);
    assert.equal(historyPage(items, 30).hasMore, true);
    assert.equal(historyPage(items, 90).visible.length, 75);
    assert.equal(historyPage(items, 90).hasMore, false);
    assert.deepEqual(historyPage(null, 30), { visible: [], shown: 0, total: 0, hasMore: false });
  });
});


describe("UBI status honesty", () => {
  it("does not imply a verified or claimable state for missing and unverified responses", () => {
    assert.match(ubiStatusText(null), /tidak diketahui/);
    assert.match(ubiStatusText({verified:false, eligible_now:true}), /Belum terverifikasi/);
    assert.match(ubiStatusText({verified:true, eligible_now:true}), /klaim memerlukan wallet aktif/);
    assert.equal(ubiStatusText({verified:true, cooldown_remaining_secs:61}), "Tunggu 2 menit");
    assert.equal(canClaimRegisteredUbi({address:"a",verified:true,eligible_now:true}, "a"), true);
    assert.equal(canClaimRegisteredUbi({address:"b",verified:true,eligible_now:true}, "a"), false);
    assert.equal(canClaimRegisteredUbi({address:"a",verified:false,eligible_now:true}, "a"), false);
    assert.equal(canClaimRegisteredUbi({address:"a",verified:true,eligible_now:false}, "a"), false);
  });
});
