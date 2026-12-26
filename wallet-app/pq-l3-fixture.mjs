// Offline, fixture-only provider preflight. Never accept external signing
// inputs or a real backup. No network request, signature or seed output.
import crypto from "node:crypto";
import fs from "node:fs";
import { addressFromHybridPubkeys, canonicalModulePayload, canonicalModulePqPayload, signedModuleHeaders } from "./lib.mjs";
import { parseRustHybridBackup } from "./pq-local.mjs";

function assert(ok) { if (!ok) throw new Error("fixture preflight failed"); }

try {
  assert(process.argv.length === 2 && Number(process.versions.node.split(".")[0]) >= 24);
  const fixture = JSON.parse(fs.readFileSync(new URL("./fixtures/hybrid-v4-interop.json", import.meta.url), "utf8"));
  const sample = fixture.rustHeaders;
  const ed = Buffer.from(sample["x-nusa-pubkey"].slice(2), "hex");
  const pq = Buffer.from(sample["x-nusa-mldsa44-pubkey"].slice(2), "hex");
  const edKey = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), ed]), format: "der", type: "spki" });
  const pqKey = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("30820532300b06096086480165030403110382052100", "hex"), pq]), format: "der", type: "spki" });
  assert(edKey.asymmetricKeyType === "ed25519" && pqKey.asymmetricKeyType === "ml-dsa-44");
  assert(addressFromHybridPubkeys(ed, pq) === fixture.address && fixture.address !== fixture.ed25519Address);
  const edPayload = Buffer.from(canonicalModulePayload("POST", fixture.path, fixture.body, String(fixture.nonce), fixture.timestamp, fixture.chainId));
  const pqPayload = Buffer.from(canonicalModulePqPayload("POST", fixture.path, fixture.body, String(fixture.nonce), fixture.timestamp, fixture.chainId));
  function verify(headers) {
    assert(headers["x-nusa-signer"] === fixture.address);
    assert(headers["x-nusa-pubkey"] === sample["x-nusa-pubkey"] && headers["x-nusa-mldsa44-pubkey"] === sample["x-nusa-mldsa44-pubkey"]);
    assert(headers["x-nusa-chain-id"] === String(fixture.chainId) && headers["x-nusa-nonce"] === String(fixture.nonce) && headers["x-nusa-timestamp"] === String(fixture.timestamp));
    const signature = Buffer.from(headers["x-nusa-mldsa44-sig"].slice(2), "hex");
    assert(crypto.verify(null, edPayload, edKey, Buffer.from(headers["x-nusa-signature"].slice(2), "hex")));
    assert(crypto.verify(null, pqPayload, pqKey, signature));
    assert(!crypto.verify(null, Buffer.concat([pqPayload, Buffer.from("!")]), pqKey, signature));
  }
  verify(sample);
  verify(fixture.nodeHeaders);
  // Fixed, public disposable test seeds, identical to pq-local.test.mjs.
  // Do not import, load or accept a key file from caller.
  const hybrid = parseRustHybridBackup([
    "NUSA_SIG_ALG=ml-dsa-44", "NUSA_PQ_SCHEME=ml-dsa-44",
    "NUSA_PQ_PUBKEY=" + sample["x-nusa-mldsa44-pubkey"],
    "NUSA_ED25519_PUBKEY=" + sample["x-nusa-pubkey"],
    "NUSA_ED25519_ADDRESS=" + fixture.ed25519Address,
    "NUSA_HYBRID_ADDRESS=" + fixture.address,
    "NUSA_PRIVKEY=0x" + "81".repeat(32), "NUSA_PQ_PRIVKEY=0x" + "82".repeat(32),
  ].join("\n") + "\n");
  verify(signedModuleHeaders(hybrid.keypair, fixture.path, fixture.body, String(fixture.nonce), fixture.timestamp,
    { chainId: fixture.chainId, pqPubkey: hybrid.pqSigner.publicKeyBytes, pqSign: hybrid.pqSigner.sign, pqScheme: "ml-dsa-44" }));
  process.stdout.write(JSON.stringify({ version: 1, scope: "synthetic_fixture_only", scheme: "ml-dsa-44", rust_fixture_verified: true, native_fixture_signed_and_verified: true, usable_for_live_signing: false }));
} catch {
  process.exitCode = 1;
}
