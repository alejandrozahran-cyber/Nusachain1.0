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
  UBI_CLAIM_DISABLED_REASON,
  balanceStateFromSettled,
  evaluateNodeChainId,
  formatBalanceState,
  isMainnetNetwork,
  parseNodeChainId,
  sanitizeSafeOrigin,
} from "./app.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

describe("web-wallet/crypto.js compatibility with wallet-app/lib.mjs", () => {
  it("matches BLAKE3 digest, standard nusa1... address, and v2 hybrid PQ address byte-for-byte", async () => {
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
    const body = JSON.stringify({ pool_id: "NUSA-USDC", trader: cliKp.address, token_in: "NUSA", amount_in: 1000, min_amount_out: 1 });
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
    const pqHex = "0x" + "aa".repeat(64);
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

    assert.equal(DEFAULT_RPC_URL, "https://rpc.zahran.live");
    assert.equal(DEFAULT_UBI_URL, "https://rpc.zahran.live");

    assert.equal(isMainnetNetwork(1313376900), true);
    assert.equal(isMainnetNetwork(20260106, "testnet"), false);

    // Verify intact SVG assets and strict CSP in index.html
    const nusaSvg = fs.readFileSync(path.join(__dirname, "assets/nusa.svg"), "utf8");
    const nusdSvg = fs.readFileSync(path.join(__dirname, "assets/nusd.svg"), "utf8");
    assert.ok(nusaSvg.includes("nusaPinkBg") && nusaSvg.includes("<svg"));
    assert.ok(nusdSvg.includes("nusdSilverOuter") && nusdSvg.includes("<svg"));

    const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
    assert.ok(html.includes("Content-Security-Policy"));
    assert.ok(html.includes("https:"));
    assert.ok(html.includes("nusa-mainnet-1"));
    assert.ok(html.includes('id="claimFaucetBtn" disabled'));
    assert.ok(html.includes("img-src 'self' data:"));
    assert.ok(html.includes('id="rpcUrlInput" value="https://rpc.zahran.live"'), "RPC URL must default to Mainnet zahran.live");
    assert.ok(html.includes('id="ubiUrlInput" value="https://rpc.zahran.live"'), "UBI URL must default to unified Rust L1 node");
    assert.ok(!/style="/.test(html), "HTML must not contain inline style attributes");
    assert.ok(!/<script(?![^>]*src=)/.test(html), "HTML must not contain inline scripts");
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
  it("parses eth_chainId hex/decimal and only accepts known Nusa chain ids", () => {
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

  it("never submits a fake UBI proof; claim path is disabled honestly", () => {
    const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
    assert.doesNotMatch(appJs, /proof_id|human_id/);
    assert.doesNotMatch(appJs, /\/ubi\/claim/);
    assert.match(UBI_CLAIM_DISABLED_REASON, /verifikasi manusia eksternal\/operator/);
    assert.match(UBI_CLAIM_DISABLED_REASON, /alamat sendiri bukan proof/);

    const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
    assert.match(html, /id="claimUbiBtn" disabled/);
    assert.match(html, /id="ubiHumanId"[^>]*disabled/);
    assert.match(html, /Klaim UBI belum tersedia/);
    // Balance/chain error surfaces exist and start unknown, not zero.
    assert.ok(html.includes('id="chainIdNotice"'));
    assert.ok(html.includes('id="balanceNotice"'));
    assert.ok(html.includes('id="balNusa">—<'));
  });
});
