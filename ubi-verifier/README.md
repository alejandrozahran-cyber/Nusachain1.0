# ZaraX UBI / World ID 4.0 staging verifier

**Pre-mainnet development foundation, not deployed, not automatic on-chain enrollment.** No
provider account, live RP credentials, real biometric verification, or chain transaction was
created by this change. The default and only accepted environment is `staging`. The return
record explicitly has `usable_for_chain: false`. Synthetic unit tests do not prove the provider
integration works; a real, consented World ID simulator round trip is a separate gate.

## Scope

- A trusted backend obtains an official RP signature for one configured enrollment action.
- A fresh, short-lived database challenge binds chain fingerprint, RP, action, nonce and canonical
  native account address to the signal. The wallet proves ownership independently by Ed25519
  signing the exact `ownership_message` (no transfer, no transaction fee).
- The completed IDKit result must be v4, staging, a single Proof of Human (issuer 1), a matching
  signal and nonce, with a nonzero canonical nullifier. Reject legacy, session, selfie and
  document proofs. They do not share the same uniqueness guarantees.
- Reject unexpected payload fields (do not inadvertently forward unrelated personal data). Forward the complete permitted proof result without remapping to the configured RP's official HTTPS
  verification endpoint. Redirects, timeouts, oversized payloads, wrong action/environment,
  unsuccessful individual proof or nullifier mismatch cannot create an enrollment. Upstream
  responses must be uncompressed, bounded, valid UTF-8 and unambiguous JSON (no duplicate
  decoded member names, excessive nesting or nonfinite numbers). Rejection does not consume
  the staging challenge. These are mocked-response guards, not live provider certification.
- A private durable SQLite transaction atomically consumes the challenge and inserts a unique
  canonical-nullifier digest and address. Persist only digest, address, verification time, and
  proof validity lower bound; transient proof and signatures are not stored or logged. No
  private keys or biometric data are accepted.

Native Ed25519 accounts are supported. Hybrid ML-DSA and EVM accounts are intentionally not
accepted: both need reviewed account-specific proof-of-possession flows, not an Ed25519 bypass.

## Local tests

Node 24+, no package installation required for fixture tests:

```sh
cd ubi-verifier
npm test
```

Tests use dummy deterministic keys and mocked responses, not valid World ID proofs. Restart,
cross-address replay, leading-zero normalization, concurrent duplicate nullifiers, wrong RP
scope, invalid signal, malformed or failed upstream responses and expiry are covered.

## Integrating a consented staging simulator

A project maintainer must create the app/action in the World Developer Portal, enable World ID
4.0, and retain its app ID, RP ID, and signing key on a private trusted backend. Do not put
the RP signing key in wallet code. Use a separately registered staging RP/action; use only
fictitious simulator accounts and a disposable test chain. The staged library does not expose
an HTTP server. A production-quality wrapper needs authentication, CSRF protection, request
size and rate limits, per-client quotas, bounded in-flight upstream calls, restrictive CORS,
TLS, and redaction of request/response bodies in logs, traces, error reporting and proxies.

Example trusted adapter (illustrative, use a reviewed/pinned official 4.x SDK and lockfile; 4.8.0 was current in the npm registry at review):

```js
import { signRequest } from "@worldcoin/idkit-core/signing";
import { StagingEnrollmentVerifier } from "./verifier.mjs";
const verifier = new StagingEnrollmentVerifier({
  databasePath: "/private/staging/ubi.db", // parent owned by service, mode 0700
  appId: process.env.WORLD_STAGING_APP_ID,
  rpId: process.env.WORLD_STAGING_RP_ID,
  action: "zarax-ubi-enrollment-v1",
  chainFingerprint: process.env.ZARAX_TEST_GENESIS_HASH, // canonical lower-case 64 hex
  signRequest: (action) => signRequest({
    signingKeyHex: process.env.WORLD_STAGING_RP_SIGNING_KEY, action,
  }),
});
```

The trusted backend calls `await verifier.issue(address)`. The caller receives the RP context,
staging, action, signal and ownership challenge. Wallet signs the UTF-8 ownership message with
its local Ed25519 key and passes the public key + signature (hex, without 0x). Never export a
seed or private key.

```js
import { IDKit, proofOfHuman } from "@worldcoin/idkit-core";
const request = await IDKit.request({
  app_id: challenge.app_id,
  rp_context: challenge.rp_context,
  action: challenge.action,
  environment: "staging",
  allow_legacy_proofs: false,
}).preset(proofOfHuman({ signal: challenge.signal }));
const connectorURI = request.connectorURI; // present/open only with user approval
const completion = await request.pollUntilCompletion({ timeout: 300000 });
if (!completion.success) throw new Error("Verification not completed");
const result = completion.result;
// Send complete verified SDK result and local wallet ownership signature to the trusted backend.
```

Backend calls `await verifier.verify({ id, publicKeyHex, signatureHex, result })`; a successful
staging result records a simulator verification, not UBI approval. The exact signal hash implementation was compared to the official 4.8.0 hashing helper on synthetic examples; the complete SDK flow still needs a consented simulator round trip. The minimal response schema is intentionally strict: any unexpected optional fields fail closed pending review. No arbitrary URL, action, environment, issuer or RP may be passed in from the client.

## Blocking production gates

1. **Do not activate this module in the current deployment.** The chain's current
   `POST /ubi/verify` accepts a proof ID from an authorized operator, and that operator role is
   shared with other powerful operations. It does not cryptographically verify World ID. It can
   overwrite the identity record for an address. The public Caddy allowlist excludes the route.
   Do not assign a full-privilege operator key to an internet-facing proof verifier or expose
   the protected route. A dedicated least-privilege attestation role or consensus proof
   validation is required, with signer revocation, deterministic replay protection, finality and
   explicit scope/expiry enforced by consensus. Keep the existing operator-required claim gate.
2. Production RP/action must be stable; changing either changes nullifiers. Back up the database,
   scope and consumed-nullifier state; restore and fail closed on inconsistency. Do not share
   staging and production stores, import simulator IDs or rewrite previously minted nullifiers.
   Multi-host verifier replicas need a single transactional database or consensus uniqueness.
3. **Proof of Human has expiration.** A lifetime `verified=true` is not sufficient for recurring
   UBI, because one person may obtain a new credential after expiration. Policy must require a
   minimum validity interval, re-verification and revocation/expiry checks for UBI claims.
   One-RP/action nullifier uniqueness does not equate to global human uniqueness across other
   providers. Do not enable multiple independent identity providers to mint separate enrollments
   without a reviewed cross-provider uniqueness policy. Define address recovery and key rotation
   without permitting a second enrolled address for the same human.
4. Separate staged mock-success, actual simulator verification, and production proof verification.
   Require exact signal-hash test vectors from pinned SDK, documented API response contract,
   same nonce/action/environment and real successful credential-specific response before enabling
   production. Test duplicate races and process restarts at network entry point, reorg/rollback,
   expiration, credential recovery, queue retries, and least-privilege role revocation.
5. Implement an explicit consent/eligibility screen, privacy policy, lawful-provider availability
   and non-discriminatory access plan in intended jurisdictions. Provider biometric enrollment is
   external; never collect or persist biometric material or raw proofs in ZaraX. Public on-chain
   identity metadata should remain minimal; do not publish raw nullifiers.
6. External audit and independent testnet required. No automatic financial payout, production
   credentials, or live database synchronization is implemented here.

## Official references checked on 2026-12-26

- [World ID IDKit integration](https://docs.world.org/world-id/idkit/integrate)
- [Proof of Human credential and request parameters](https://docs.world.org/world-id/idkit/credentials)
- [Verify API](https://docs.world.org/api-reference/developer-portal/verify)
- [On-chain proof field reduction](https://docs.world.org/world-id/idkit/onchain-verification)
- [Proof expiration and minimum validity](https://docs.world.org/world-id/protocol/expiration)
