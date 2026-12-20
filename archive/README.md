# Archive — quarantined code (Wave 1, 2026-12-20)

**DO NOT USE anything in this directory.** Nothing here is built, tested,
deployed, or referenced by production code, CI, Docker, or compose. It is
kept only so history and ideas are not lost while Zahran decides on final
deletion. Quarantine was done with `git mv`, so `git log --follow` still
traces every file to its original path.

Source: full-repo audit 2026-12-20 (§3 items C6/C7/C9/C10, D5/D9/D11,
§6 priority 3). Baseline before quarantine: HEAD `9416e9b`,
`cargo test --workspace --locked` = 351 passed / 0 failed / 6 ignored.
Five unique tests lived inside the quarantined Rust files below
(`executor_extreme` 1, `state_batched` 1, `redis_state` 2, `gpu_verify` 1).
They were compiled into both the lib and the node binary, so the
workspace total drops by 10 (351 -> 341 passed, 0 failed, 6 ignored;
lib 88, node bin 229, zkvm_prove 17, nusa-vm 7) — no production test
was removed.

To revive any item: it must come back as a real implementation wired into
a production path with tests, not by moving the file back. Each entry
states what that requires. Per Zahran's direction (2026-12-20 evening),
quarantine is a fix-and-restore queue, not a permanent home: every item
below is to be fixed, wired, and tested back into the tree in daily
batches, until no unused code remains. Revived so far: `web3-client/`, `monitoring/`, `pq-ffi/` (batch 1) and
executor variants + benchmarks (batch 2), same evening. Remaining after batch 3: `scripts/` only. Batch 4 (2026-12-20) rewrote
those generators as the honest measured optimizer
`scripts/executor_optimizer.py`; the archive is now empty of code items
in the canonical local tree. Copies of revived items may still exist on
the remote because the snapshot push cannot delete paths; physical
deletion awaits a regular git push.
Batch 3 (2026-12-20) revived `kms/` as a secure rewrite and wired all
16 Go packages into `l1-core/cmd/nusa`; see
`CHANGES-DEQUARANTINE3-20DES.md`.

---

## 1. `kms/` — DANGEROUS, never use (audit D11)

Formerly `kms/` (Go module, `wallet.go`).

Why quarantined: the HD wallet is a placeholder that would lose user
funds. The mnemonic is deterministic — the same first 12 words for every
wallet — signing is `sha256(privkey || hash)`, and key export is XOR.
Anyone who has read this file can derive every wallet it ever created.
Only the Dilithium part was sound, and it had no consumer. A
`//go:build ignore` tag was added on quarantine so it is not buildable
even inside `archive/`.

Revive condition: do not revive this code. Write a new KMS from scratch
with real BIP-39 entropy (CSPRNG), standard derivation, authenticated
encryption for export, and test vectors — then get it reviewed before
any real key touches it. Wallets already created with the old code (if
any) must be treated as compromised and emptied.

## 2. `pq-ffi/` — orphan FFI (audit C6) — REVIVED 2026-12-20

Formerly `pq-ffi/` (Rust cdylib, Dilithium/SPHINCS+ FFI).

Why quarantined: outside the Cargo workspace, zero tests, and its only
intended consumer (a Dart/Flutter wallet) no longer exists in this repo.

Revived 2026-12-20 (de-quarantine batch 1): back in the workspace as a
tested library surface — 10 tests (roundtrip/tamper/misuse/buffer
protocol), a runnable example consumer, a C header, and a compiled C
consumer proof. Misleading `dilithium*-aes` aliases now return
unsupported instead of silently running non-AES code. Honest limit: no
in-repo production consumer yet; it is a library for external wallets,
documented as such in `pq-ffi/README.md`. The archived copy was removed.

## 3. `monitoring/` — not deployed, partially uncompilable (audit C10) — REVIVED 2026-12-20

Formerly `monitoring/` (`economics.py`, `enterprise_security.go`,
`metrics.go`, `security.go`).

Why quarantined: referenced by no compose service, no CI job, and no
Dockerfile; parts do not compile as-is; economics/security claims were
invented.

Revived 2026-12-20 (de-quarantine batch 1) as real observability config:
`monitoring/` now holds the Prometheus scrape config (node `/metrics`),
Grafana provisioning (datasource + dashboard querying only real series
`nusa_block_height`/`nusa_tx_total`), and a wiring test; compose gained
a Prometheus service and Grafana points at it. The legacy Go/Python
code and the fabricated-constant dashboards were deleted, not restored
(history remains in git). See `monitoring/README.md`.

## 4. `web3-client/` — legacy client (audit C9) — REVIVED 2026-12-20

Formerly `web3-client/` (Node scripts).

Why quarantined: no transaction signing, partially stale `eth_*` method
usage, superseded by `wallet-app/` (CLI, real signing) and
`web-wallet/` (browser, real signing). Live doc references
(`DOCKER_QUICKSTART.md`, `docs/DEX_API.md`) were updated/removed.

Revived 2026-12-20 per Zahran's direction (everything implemented and
integrated, no unused code): the archived copy was removed and
`web3-client/` now contains a real zero-dependency ESM client library
for the current RPC surface, with Ed25519 signing via `wallet-app/`
primitives, secp256k1 v3 transfer signing, examples, and offline tests
(`web3-client/README.md`). The legacy scripts were not restored.

## 5. `rust-core/` — fake executor variants + simulated state (audit D5–D8) — REVIVED 2026-12-20

Formerly in `src/core/`, declared in `src/core/mod.rs` but called by no
production path (verified by grep: only `mod.rs` and each other
referenced them; the real path is `src/core/executor.rs`
`TransactionExecutor` + `src/core/state.rs` `WorldState`, both kept):

| File | Problem |
|---|---|
| `executor_batched.rs` | Optimistic receipts, state not really applied |
| `executor_fast.rs` | "Fire and forget for benchmark" execution |
| `executor_mega.rs` | Optimistic receipts on top of fake batched state |
| `executor_extreme.rs` | Optimistic receipts on top of fake Redis state |
| `state_batched.rs` | `batch_load` gives every account balance 1,000,000; `batch_commit` never writes the DB |
| `redis_state.rs` | A `HashMap`, not Redis |
| `gpu_verify.rs` | CPU rayon, not GPU |

The `pub mod` declarations were removed from `src/core/mod.rs` (with a
comment pointing here). No production call path had to be rewired,
because none existed — removing these changes no runtime behavior, only
removes fake receipts from the crate's public surface.

Revive condition: a variant returns only if it applies state through
the real `WorldState`/Postgres path, verifies signatures, returns
receipts that match committed state, and is benchmarked with
`scripts/benchmark_tps.py` (finalized TPS), not in-memory simulation.
Names must say what the code does (no "redis"/"gpu" without Redis/GPU).

## 6. `rust-core/benchmark.rs` + `examples/benchmark_*` — theoretical TPS (audit D9) — REVIVED 2026-12-20

Formerly `src/core/benchmark.rs`, `examples/benchmark_comparison.rs`,
`examples/benchmark_theoretical.rs`, and `examples/test_batched_simple.rs`
(the last is the same simulation family: sleep-based fake DB timings).

Why quarantined: TPS numbers from constants/simulation (including a
sharding claim of 800,000 TPS), not from the chain. These numbers must
never be quoted as throughput. The honest measure stays:
`scripts/benchmark_tps.py` (finalized TPS against a running node) and
`src/bin/tps_bench.rs` (in-memory pipeline, labelled as such).

Revive condition: none. New benchmarks measure a running node or are
labelled in-memory pipeline numbers with the method stated.

## 7. `l1-core-pkg/` — 16 orphan Go packages (audit C7)

Formerly `l1-core/pkg/*`. Import-graph check (grep for
`zahran-2-chain/l1-core/pkg/...` across `l1-core/`):

- **Kept wired:** `pkg/mempool` (imported by `l1-core/cmd/nusa/main.go`,
  the event receiver) and `pkg/crypto` (imported by `pkg/mempool`).
  `l1-core/` still contains exactly `cmd/nusa` + those two packages, so
  `l1-core/Dockerfile` (`go build ./cmd/nusa`) is unaffected.
- **Archived (16):** `adoption`, `blockchain`, `compliance`,
  `consensus` (incl. the claimed TurboBFT), `dao`, `gas`, `ipx`,
  `lightclient`, `mev`, `modular`, `oracle`, `state`, `storage`,
  `tokenomics`, `ubi` (the entire Go UBI implementation), `validators`.
  None is imported by `cmd/nusa`; the only internal import among them
  was `tokenomics -> ubi`, both archived together.

Also archived: `scripts/ubi-server.service`, a systemd unit pointing at
`l1-core/bin/ubi-server`, a binary with no source in the repo (audit
E10). `scripts/nusa-blockchain.service` had its `Requires=`/`After=`
dependency on that unit removed.

Revive condition: a package returns only when `cmd/nusa` (or another
kept binary) actually imports it, it builds under `go build ./...` in
`l1-core`, and CI covers it. Go UBI in particular must not return as a
second UBI implementation next to the Rust one without a decision on
which is authoritative.

## 8. `scripts/` — generators that recreate quarantined code

`implement-aggressive-cache.sh`, `optimize-aggressive.sh`, and
`optimize-ultimate.sh` write the fake executor/state files of item 5
back into `src/core/` and patch `mod.rs` to re-add them. Leaving them in
`scripts/` would silently undo this quarantine, so they are archived
with the code they generate. `scripts/optimize-tps-phase1.sh` was kept:
it regenerates `state_cache.rs` / `block_stm_optimized.rs`, which are
orphan-but-not-fake (audit C1/C3) and outside this slice — flagged for a
later decision.

Revived 2026-12-20 (de-quarantine batch 4): rewritten as
`scripts/executor_optimizer.py`, which measures executor variants on
identical signed tx sets, verifies outcome equivalence, and recommends
a variant only above a margin threshold. The three old script names now
delegate to it. `ubi-server.service` was not revived: the Go UBI module
is wired into the l1-core sidecar (batch 3), no separate binary exists.

---

## Reference updates made with this quarantine

- `src/core/mod.rs`: removed the 8 `pub mod` declarations (item 5/6),
  left a pointer comment. Real executor/state untouched.
- `Cargo.toml`: workspace `exclude = ["archive"]`.
- `.dockerignore`: `archive/` excluded from the Docker build context.
- `DOCKER_QUICKSTART.md`: removed `web3-client` deploy step and the
  `ubi-server` health-check loop.
- `docs/DEX_API.md`: removed the dead `../web3-client/` SDK link.
- `scripts/nusa-blockchain.service`: removed dependency on the archived
  `ubi-server.service`.
- CI (`.github/workflows/ci.yml`), `docker-compose.yml`, Dockerfiles:
  checked — none referenced quarantined paths, no change needed.
- Historical documents (`AUDIT_REPORT.md`, `PROJECT_COMPLETE.md`,
  `ULTIMATE_OPTIMIZATION_GUIDE.md`, `ARCHITECTURE.txt`, `CHANGES-*.md`,
  `docs/TPS_OPTIMIZATION.md`, …) still mention the old paths. They are
  records of their time and are handled by the claims-cleanup slice
  (superseded banners), not rewritten here.

Note: the GitHub connector available for the Wave 1 push cannot delete
paths, so the old quarantined paths on the remote were overwritten with
non-functional tombstone stubs in the same snapshot commit. Physical
deletion of those stubs awaits a regular git push. The canonical local
tree contains only this archive.


Revival note (batch 2, 2026-12-20): items 5 and 6 returned as real
implementations in `src/core/` + `examples/` — batched/fast/mega/
extreme executors apply real state with sequential-equivalent
receipts (equivalence-tested), `state_batched` loads/persists real
accounts, `redis_state` is an honestly-named in-memory cache,
`gpu_verify` is parallel CPU verification wired into the executor,
and benchmarks only report measured in-memory execution, labelled
not-finalized. Archived copies were removed; see
`CHANGES-DEQUARANTINE2-20DES.md`.
