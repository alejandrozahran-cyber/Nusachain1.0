# Pre-testnet PQ migration: ML-DSA-44 transaction v4

Legacy Dilithium2 (native hybrid tx v2) is retired before public testnet.
RUSTSEC-2026-0593 has no upstream patch. The shared Rust crate uses the
FIPS 204 implementation fips204 0.5.2, which includes fixes for
RUSTSEC-2026-0682 and RUSTSEC-2026-0707. Independent security review is
still required. This is not an assertion of a validated FIPS module.

- Native hybrid wire version is 4. Versions 1 (Ed25519) and 3
  (secp256k1/EVM) and chain IDs and tokenomics are unchanged.
- Hybrid address commitment domain: `nusa-addr:mldsa44:v4`.
  Tx signing: `nusa-tx-ed25519:mldsa44:v4` and
  `nusa-tx-pq:mldsa44:v4`. Request PQ domain:
  `nusa-signed-request-pq:mldsa44:v4`. Headers:
  `x-nusa-mldsa44-pubkey`, `x-nusa-mldsa44-sig`.
  FIPS 204 pure mode with empty context signs these protocol inputs.
- Public key is 1312 bytes, signature 2420 bytes, secret 32-byte FIPS 204
  keygen seed. Same-sized legacy public/signature bytes do not imply
  compatibility; old wire version and old authentication headers reject.
  FFI names are explicitly ml-dsa-44/65/87; legacy names reject.
- Existing hybrid addresses change; no automatic account balance/nonce
  migration, and existing secret files must never be overwritten.
  This is a pre-public-testnet protocol cutover, not safe for an existing
  funded network. Back up the old keys and data; only regenerate with
  explicit operator authority. For a fresh testnet keep the existing
  Ed25519 seed if desired and generate a NEW ML-DSA seed. Use
  `NUSA_SIG_ALG=ml-dsa-44 NUSA_KEY_OUT=/path/to/new-keys.env`
  with `gen_nusa_tx` (existing Ed25519 seed via NUSA_PRIVKEY); do not
  expose key material. The output must be a **new, nonexistent file**;
  the helper uses exclusive creation with mode 0600 on Unix, refuses
  existing files/symlinks, and exports both seeds, the PQ public key,
  exact scheme selectors, and the Ed25519/hybrid public addresses.
  This is a plaintext private backup; protect it offline. The explicit
  metadata allows a local restoration without reconstructing the PQ
  public key from console history. If PQ key fields are supplied,
  Ed-only mode (including its default) is refused instead of silently
  signing from a different address. Never reuse a legacy Dilithium seed
  as if it were a compatible ML-DSA key.

  Current BFT consensus uses Ed25519, so the validator kit records
  separate `consensus_address` and `hybrid_account_address` fields.
  The kit's cryptographic preflight verifies both paired keys and
  address commitments. Existing legacy manifests using a single
  hybrid `address` are preserved; a hybrid `NODE_ID` is rejected
  rather than silently changed. Back up and review configuration
  before using the Ed25519 consensus address, and coordinate any
  network-wide validator membership change. Do not delete old keys.
  The kit will not certify `NUSA_REQUIRE_PQ=true` until a reviewed,
  versioned consensus and account migration is implemented.

- The offline Rust helpers `gen_nusa_tx` and `sign_module_request`
  apply numeric/default signing settings only for absent environment
  fields. Explicit malformed or non-UTF-8 configuration is rejected,
  rather than silently selecting defaults, a fresh identity, or
  classical signing. Clear unused PQ fields and scheme selectors for
  intentionally Ed25519-only use. For an existing hybrid identity,
  supply both matching keys and `NUSA_PQ_SCHEME=ml-dsa-44`; the request
  signer also rejects a conflicting explicit `NUSA_SIG_ALG`. The
  printed POSIX curl example quotes the validated HTTP method token.
  Explicit local `NUSA_REQUIRE_PQ=true` requires hybrid signing, and
  malformed boolean values are rejected; absent policy still defaults
  to false. These are local signing-input checks, not remote PQ-policy detection
  or an activation of any network policy. Regression tests:
  `cargo test --locked --test signer_cli_input`; use disposable fixtures.
- Post-quantum is still opt-in and limited to native hybrid transactions
  and signed module requests. The Node CLI and SDK may explicitly read the
  existing owner-only Rust hybrid backup with a supported Node 24+ native
  ML-DSA-44 provider. Both keypairs and derived addresses are validated;
  there is no silent downgrade, automatic migration, file rewrite, or
  encrypted hybrid wallet. The backup remains plaintext and test-only. Consensus, Ethereum tx, L3, bridge and
  browser wallet are not end-to-end quantum-resistant.
  The CLI honors an explicitly configured local `NUSA_REQUIRE_PQ=true`:
  wallet identity selection and signing require explicit ML-DSA-44
  configuration or the owner-private hybrid backup; classical keyfile
  create/import/migrate refuses required or conflicting hybrid policy
  before reading keys, prompting or writing output. Invalid boolean
  policy fails closed. Public address-only balance queries remain
  available without a signer. The local setting does not authenticate
  the remote node's PQ policy or enable PQ support in other clients.
- L3's Python signer is classical-only: both compose services inherit
  the node PQ policy, and the client refuses startup (including dry-run
  and injected keys) for required PQ, unsupported schemes or any hybrid
  key fields. It does not silently generate or sign from the separate
  classical address. This is configuration preflight only, not detection
  of an independently configured remote node's policy. The Go KMS is
  likewise classical-only. For the existing test-only owner-private v4
  backup, use the already reviewed Node 24+ CLI offline command
  `node wallet-app/nusa-wallet.mjs address --hybrid-backup /path/to/backup`
  without other signing configuration. Do not use the Go KMS to import
  or replace this hybrid backup; it currently supports encrypted v2
  classical keyfiles only. No private key file is modified.
- Offline L3 native provider preflight is a fixture-only Python-to-Node
  integration: Python copies independently hash-pinned Node executable,
  helper, wallet modules and public Rust/Node fixture into a private
  temporary directory, checks regular-file ownership and write modes,
  then runs the fixed test with bounded CPU, memory, output, wall time,
  no inherited configuration or input. The Node helper verifies the
  Rust and Node public fixture, signs and verifies a known disposable
  fixture using the existing native ML-DSA-44 and Ed25519 providers,
  and returns only fixed capability booleans (no headers or signature).
  It does not access real backups, RPC, or the live L3 signer. Test:
  `python3 scripts/test_l3_pq_preflight.py --node "$(command -v node)"`
  on Linux with Node 24+. The test computes pins only for disposable
  synthetic fixtures; actual operators must obtain expected hashes
  independently from a trusted reviewed release. This is a bounded
  process, not a general sandbox, not proof of live key compatibility,
  and does not enable PQ signing by L3; the fail-closed configuration
  guard remains unchanged. The Python package can call
  `run_fixture_preflight` explicitly in a suitable operator-local
  environment, not via the L3 API or container startup.
- Verify all CI jobs, cargo audit, Python audit, known vectors,
  null/malformed/tampered rejection and fresh testnet interoperability.
  No mainnet release or migration of funded accounts is authorized.

### Disposable encrypted-backup experiment (not a wallet format)

`node --test wallet-app/pq-encrypted-fixture.test.mjs` on Node 24+
exercises a fixed-version, in-memory test envelope over the existing
published disposable Rust/Node v4 fixture. It uses native scrypt
(N=65536, r=8, p=1, 128 MiB memory cap) with a random 16-byte salt
and AES-256-GCM (random 12-byte IV, 16-byte tag). The version, length,
salt and IV are authenticated with a distinct test-only domain.
The reader bounds sizes, authenticates before decoding, validates
both native keypairs and the hybrid address, and returns only public
identity. Wrong passwords, modified fields and inconsistent identities
fail closed. Buffer clearing is best effort; JS strings and native
provider objects cannot guarantee zeroization. No production code,
file migration, user keys, actual backup format, signer output, key deletion
or real wallet recovery is authorized or implemented by this test.
