# De-quarantine batch 3 — kms secure rewrite + Go packages wired (20 Dec 2026)

Per Zahran's direction: quarantined code is fixed and restored, not left
in archive; end state is everything implemented + integrated, no unused
code. This batch empties the archive queue except `archive/scripts/`
(generators that recreate fake executors — awaiting Zahran's decision:
delete permanently or rewrite as an honest optimizer).

## kms/ — rewritten from scratch, old code not reused
- BIP39 English mnemonic from crypto/rand (12/24 words), checksum
  validation, PBKDF2-HMAC-SHA512 seed, SLIP-0010 Ed25519 derivation
  `m/44'/1313376900'/account'/0'`, address
  `bech32("nusa", blake3(pubkey)[0..20])` — identical scheme to
  `wallet-app/`, proven cross-compatible both directions on the
  published `abandon…about` vector.
- Real Ed25519 sign/verify. Encrypted export is the wallet-app v2
  keyfile byte-for-byte: scrypt + AES-256-GCM, address/pubkey as AAD,
  hostile scrypt parameters rejected, no plaintext fallback.
- Real consumer: `kms/cmd/kms` CLI (create/restore/sign/verify/
  export/import), secrets via env or no-echo prompt, mnemonic shown
  only on explicit `--show-mnemonic`, keyfiles 0600.
- Library prints nothing. No generated secrets in code/tests.
- Limits: no recovery, weak keyfile password still brute-forceable
  offline, English wordlist only, no multisig/PQ-hybrid (Rust v2 path).

## l1-core/pkg/* — 16 orphan packages wired into cmd/nusa
All 16 restored and imported by the Go sidecar module registry
(`l1-core/cmd/nusa/modules.go`), fed by the same Rust block/tx events,
served at `GET /v1/modules` and `GET /v1/modules/{name}`.
Authority boundary stated in every response: Rust core is
authoritative; Go modules mirror/measure/serve stats and never mint,
finalize, or pay out. In particular Go UBI/tokenomics are accounting
models (pool starts empty, explicit `FundPool`), Rust UBI pool pays.

Disposition per package (all wired, all compile under `go build ./...`):
adoption, blockchain (prev-hash checked mirror, invented genesis
balance removed), compliance (AES-256-GCM attribute encryption;
"ZK proof" is an honest hash commitment, Verified=false), consensus
(counts only recorded votes, metrics computed not hardcoded; Rust BFT
authoritative), dao, gas (actual gas-used required, no assumed 70%),
ipx (prepare commitment hash, no simulated latency), lightclient
(FastSync requires a real header fetcher, fails closed; wired to the
sidecar event store), mev (frontrun detection on tx events), modular
(gzip DA compression), oracle (simulated price updates deleted),
state (gzip-measured compression), storage, tokenomics, ubi (PIN
scrypt-hashed, biometric proof checked against registered hash,
ProofOfHumanity fails closed, pool starts empty), validators.

## Tests
- Go: `go test ./...` in `l1-core` (cmd + blockchain, compliance,
  consensus, gas, lightclient, state, ubi) and `kms` (8 tests) green;
  `go vet` clean. CI go-l1-core/go-kms jobs are prepared locally but
  the workflow-file push was rejected (403, integration lacks
  workflows permission) — pending a push with that permission.
- Rust: `cargo test --workspace --locked` 382 passed / 0 failed /
  7 ignored (lib 101, node bin 247, zkvm_prove 17, pq-ffi 10,
  nusa-vm 7) — unchanged from batch 2 baseline, no Rust code touched.
- Secret scan of the diff: clean (no generated mnemonics/keys).

## Honest limits
- Go modules are sidecar models, not a second authoritative chain;
  several remain in-memory and reset on restart.
- Snapshot push cannot delete paths: archived copies under
  `archive/kms/` and `archive/l1-core-pkg/` remain on the remote until
  a plain git push deletes them; the live tree is `kms/` + `l1-core/`.
