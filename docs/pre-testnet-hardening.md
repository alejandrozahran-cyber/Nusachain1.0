# Pre-testnet hardening checkpoint 01

Base: batch 85 (`2f109659b1f9306a483d9063e68d92fa9c31bc60`).
This work carries forward the applicable fixes from the earlier batch-84
audit without reverting batch-85 RPC, container or validator-kit changes.

| Audit work item | Status |
| --- | --- |
| H-03 snapshot import lock ordering | Patched; concurrent RPC/P2P regression exercises anti-rollback and bounded completion; CI pending |
| H-07 PG tokenomics restart | Regression now modifies the actual persisted counter row; scratch PG CI pending |
| H-05 RPC access | Batch-85 allowlist and distinct public key retained; snapshot import additionally requires an internal key; live proxy and root JSON-RPC policy tests pending |
| H-01 dependency vulnerabilities | CI scan failures now block; individual advisories still require triage/remediation |

The other findings remain open until explicitly checked against the latest
source and runtime evidence. This patch does not change the 19M cap,
allocations, vesting, rewards, consensus rules, or launch status.

Before merging, run Rust formatting and workspace tests, the PostgreSQL
boot/restart integration suite using a disposable database, all applicable
Compose/Caddy/validator-kit static checks, wallet tests, and cargo/pip
vulnerability scans. Snapshot import now requires a configured internal
RPC API key, including local recovery. Existing validator-kit recovery
instructions already supply it. Test missing, wrong, public and internal
keys; verify concurrent block apply/import and independent validator sync.
Do not deploy or announce readiness before all release gates pass.

## Operator evidence: committed snapshot exports and testnet mesh

The follow-up adds a guard around certified P2P and single-node snapshot
exports so they cannot read an active speculative transaction. Regression
tests hold an ambient transaction, alter a balance, require the export to
wait, roll back and verify the committed snapshot. This targets M-04;
full RPC/admission read isolation (H-08) and independent snapshot trust
(H-04) remain open. Do not share a snapshot MAC master key to bypass H-04.

After the independent testnet hosts are available, create an operator-local
JSON manifest of at least ten distinct validators, with these fields per
entry (use actual public validator identities, not placeholders):

```json
[
  {"validator": "nusa1...", "url": "http://127.0.0.1:18541", "api_key_env": "VALIDATOR_01_RPC_KEY"}
]
```

Use per-host SSH forwards to private RPC ports or authorized HTTPS RPCs;
never expose private RPC ports or put API-key values in the manifest.
Use ASCII DNS names (IDNs as punycode) or canonical IP literals. The
probe normalizes case, default ports and IPv6 spellings before endpoint
deduplication, and rejects malformed ports, trailing DNS dots, control
characters, percent-escaped authorities and backslashes before obtaining
operator credentials. Canonical origin comparison is not proof that DNS
aliases resolve to independent machines or that operators are independent.
The probe rejects mainnet chain IDs, checks that each endpoint reports its
expected active validator, distinct node IDs, matching genesis/config and
active set, and matching committed block hashes/Merkle roots at three
advancing heights. The CLI uses an isolated read-only worker with an overall
wall-clock supervision budget of the requested duration plus five seconds
for startup/shutdown, followed by bounded termination grace. A socket timeout
alone is only an inactivity limit. Treat only exit code zero with complete
JSON as success, never a timeout, interruption, or partial output. Duration
is limited to seven days. Run from the repository root:

```bash
python3 -m unittest scripts.test_verify_testnet_mesh -v
python3 scripts/verify_testnet_mesh.py /path/to/private-manifest.json \
  --expected-config-hash "$TESTNET_CONFIG_HASH" \
  --expected-genesis-hash "$TESTNET_GENESIS_HASH" \
  --seconds 300 --checks 3 > testnet-mesh-evidence.json
```

Use the expected hashes from the independently agreed testnet spec, not
values discovered from the endpoints being tested. Each manifest entry
requires a separate operator-local API-key environment variable; actual
credentials never appear in the manifest or output. Use distinct printable ASCII
API-key tokens without whitespace (maximum 512 bytes; generated keys fit).
The probe refuses malformed headers before a request and reports only numeric
HTTP error status or a local transport diagnostic instead of arbitrary
remote reason text, which could reflect a key. The probe rejects
invalid Bech32 identities (including the reported active set), epoch errors,
node ID changes and regressions. The manifest is bounded to 256 KiB and
10–128 entries (the existing active-validator cap); responses reject duplicate
JSON members, non-finite numbers, invalid RPC correlation IDs, and noncanonical
heights or commitment hashes. The state root must use the current
`merkle-v2-consensus-auth-nonces` scheme. The probe also compares the reported
next-height epoch, ordered validator roster, suspended members, raw epoch
weights and reported quorum mode, total and threshold before/after each
observation and across all observed validators at the same height.
Inconsistent metadata fails even when another validator is lagging. The
probe checks threshold arithmetic and positive epoch weights, not any
cryptographic certificate or independently recomputed weighted consensus
decision. The isolated genesis mode requires consistent next-height quorum
metadata across the complete manifest. These checks strengthen the
read-only evidence parser, not consensus or independently authenticated
finality.

### Optional isolated genesis preflight (before peering)

After agreeing the independently computed canonical genesis manifest and
its expected initial Merkle root, compare **all** configured testnet validators
while isolated at height zero, before enabling peering. Use the same private
operator manifest as above, but it must cover the complete agreed active set:

```bash
python3 scripts/verify_testnet_mesh.py /path/to/private-manifest.json \
  --expected-config-hash "$TESTNET_CONFIG_HASH" \
  --expected-genesis-hash "$TESTNET_GENESIS_HASH" \
  --genesis-preflight-root "$TESTNET_INITIAL_ROOT" --seconds 180 \
  > testnet-genesis-preflight.json
```

Supply the initial root from independently verified genesis artifacts, not by
copying the root from one of the endpoints under test. The probe rejects any
advanced height, connected peers, pending module operations, inconsistent
live roots, missing validators or contradictory stored initial commitments.
A height-zero root can be observed even if no stored block-payload commitment
exists: the JSON marks that distinction and reports only isolated RPC evidence.
This neither creates nor certifies the genesis manifest; it **does not**
authorize peering, a launch, or a substitution for the advancing-height test or
soak. It is entirely read-only and declines mainnet chain IDs. Keep the
validators isolated until separate operator and protocol approval.

For the 24-hour independent-host convergence/progress evidence during an
agreed synthetic mixed-workload soak, use the same operator-local manifest:

```bash
python3 scripts/verify_testnet_mesh.py /path/to/private-manifest.json \
  --expected-config-hash "$TESTNET_CONFIG_HASH" \
  --expected-genesis-hash "$TESTNET_GENESIS_HASH" \
  --seconds 86400 --checks 3 --interval 5 --timeout 8 \
  --soak-max-gap 120 > testnet-mesh-soak.json
```

The opt-in soak mode does not exit successfully when it first matches three
heights. It observes for the entire requested duration (up to seven days),
requires a new common finalized height within the configured progress gap
from startup, between observations and through the end, and returns
relative observation times, elapsed duration and matched-height count.
A network/identity/commitment error, regression, excessive observation
count or progress gap fails closed. A moving tip is retryable only within
the bounded gap. This read-only probe does not generate transactions; a
separately agreed synthetic test-only load must keep the network producing
blocks. The example 120-second bound is an explicit observation policy,
not a protocol setting. It samples endpoints and cannot prove properties
between observations or validate an independently reconstructed certificate.
Do not use it for planned fault/outage drills without recording those as
separate scenarios. No 24-hour multi-host soak has been performed here.

A successful probe is convergence evidence only, not proof of independent
operators or Byzantine tolerance. Keep the report private if it contains
operator data. Verify ownership/host independence, controlled offline and
partition scenarios, restart/fast-sync, a sustained mixed-workload soak,
resource budgets, signed releases, and an external review separately. No
live endpoints or independent hosts are claimed by the unit tests.

## H-01 dependency remediation: Wasmtime runtime

L1 and L2 pin Wasmtime 36.0.25 (the 36.x security release dated 17 December
2026; see https://github.com/bytecodealliance/wasmtime/releases/tag/v36.0.25).
The build enables only Cranelift, the core runtime and std, instead of the
old default feature set. The fuel API is migrated to set/get fuel, with
L2 consumption computed via checked subtraction. Host import signatures
remain exact (not subtype matches). The consensus config hash binds the
runtime version so old and new peers will not silently mix; coordinate any
upgrade before starting the network. No reward, fee, allocation or chain-ID
changes are made.

Local `cargo check --workspace --locked`, `cargo fmt --all -- --check`,
and `git diff --check` pass. Full execution/regression tests, PostgreSQL
restart, Docker builds, and blocking dependency audits must still pass in
CI before merge. The other cryptography and database dependency findings
remain open; no advisory exceptions have been added.

## H-01 dependency remediation candidate: SQLx and SQLite lockfile

SQLx is pinned to 0.9.1 with PostgreSQL, Tokio runtime, JSON, BigDecimal,
and derive support; unused default features are disabled. The regenerated
lockfile removes `rsa` 0.9.10 and selects patched `libsqlite3-sys` 0.39.0.
Those two packages were present in the prior lockfile even though the
active PostgreSQL runtime did not resolve them in its target dependency
tree. This change does not alter storage schema or tokenomics.

Local formatting, manifest metadata and diff checks passed. The local
compile could not download a required newly resolved crate under the
cloud computer's network restrictions; full workspace, PostgreSQL
persistence, Docker and blocking audit verification therefore require CI.
No audit exceptions are introduced, and the PR must remain unmerged
until the required tests and audits pass.

The first SQLx 0.9.1 CI run reduced cargo-audit findings from five to three
but rejected dynamic SQL under the new `SqlSafeStr` API. The follow-up
replaces hardcoded table-name formatting with literal statements, limits
unused generic database helpers to static SQL, and uses a single typed
savepoint builder (fixed enum-selected syntax + numeric counter only).
No user data is interpolated into raw SQL; normal data remains bound.
The new savepoint regression and existing PostgreSQL atomicity/restart
suite must pass before this follow-up can be considered verified.

## Public branding consistency (ZaraX)

The wallet, explorer and chain display names already use **ZaraX**. Remaining
public-facing display text (KMS help/keyfile warning, bridge relayer logs,
Grafana title, auditor messages and client mock), project-facing comments,
and package discoverability metadata now match that capitalization. The
systemd example links to the repository README instead of an unverified
legacy documentation domain. Existing crate/CLI/package identifiers, Go
module paths, Docker/metric identifiers, deployed service paths, HTTP header
strings, chain IDs, address HRPs, keyfile AAD and consensus-bound seed data
are deliberately unchanged. Historical archives and legal attribution are
not rewritten. Local JS suites (explorer, web wallet, CLI wallet, relayer,
web3 client and monitoring) passed, as did Python syntax and Rust formatting;
CI verifies the complete branch and Go integrations before merge.

## H-01 partial mitigation: portable legacy Dilithium verifier

The unpatched `pqcrypto-dilithium` advisory concerns AVX2 verification.
Both root and FFI manifests now disable default/AVX2/NEON features and
select only `std`, forcing the portable PQClean implementation without
changing existing Dilithium2/3/5 key and signature encodings. The same
feature selection was verified offline using `cargo tree -e features -i
pqcrypto-dilithium --workspace --locked`; 10 FFI tests and 2 CLI tests
passed against the preceding Wasmtime checkpoint. CI also checks that
optimized features cannot be reintroduced through feature unification.
The consensus configuration fingerprint binds the verifier selection,
so nodes with differing signature-validation behavior cannot handshake.
This is mitigation, **not** removal of the vulnerable package: cargo-audit
still flags it. Keep the audit blocking, do not declare the finding closed,
and review a maintained compatible implementation or a coordinated
algorithm migration before enabling real-value PQ traffic.

## H-01 candidate: classical signature dependency migration

Candidate upgrades pin ed25519-dalek 3.0.0 and k256 0.14.0, retaining
existing wire encodings, deterministic prehash signing, recovery IDs,
and addresses. OS entropy is read through the existing getrandom-enabled
rand_core 0.6 interface into zeroized seed buffers; FFI reports an internal
error on entropy failure. The consensus handshake binds the verifier version
pair. The temporary crypto lock resolver runs only for this repository's
hardening PR #2 with read-only credentials, produces a lockfile and hash,
and checks patched curve25519-dalek, crypto-bigint and ECDSA versions.
The lockfile must be reviewed, committed, the temporary resolver removed,
and the ordinary locked tests and blocking audits passed before merge.
This is a candidate, not a claim of verified behavior or security.
