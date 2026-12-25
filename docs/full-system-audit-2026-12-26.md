# ZaraX full-system internal audit — 26 December 2026

**Status: pre-mainnet, NO-GO for real assets.** This is an internal code and
test-evidence audit, not a security certification or an independent audit.

## Scope and evidence

Baseline: main commit `772725cdafa93d9024aac34cd4c156f71b959da6`,
tree `355bd338e24cdba41173999977d57c748e66e18f`, PR #15 exact tested head
`a06047c50c8d3c949710b5af84defc242a835ec1`, Actions run 51834121590.
The active tree comprises 276 tracked files (blob IDs and byte lengths
verified against GitHub); another 120 archived historical documents are not
current production code. No claim of exhaustive path coverage is made.

Baseline evidence: 13/13 required CI jobs succeeded, 920 Rust tests passed
(0 failed, 15 ignored by the ordinary workspace command), selected ignored
Postgres checks executed separately; optimized Docker node built; live
scratch Postgres restart and Caddy/direct RPC authorization passed. FIPS 204
ML-DSA dependency is present; blocking Rust dependency audit found no
blocking advisory (11 permitted warnings), pip-audit reported no known
vulnerabilities. This is not an image SBOM or external audit.

Rerun locally from the exact baseline source: six JavaScript suite commands
(explorer, web wallet, CLI wallet, bridge relayer, JS client, monitoring)
passed. Python L3 suite 83 passed; expanded static script suite exposed
a YAML parser issue when PyYAML was installed. The local computer lacks a
Rust toolchain, Docker and a usable Go compiler; Rust/Go/runtime reruns
require the dedicated GitHub Actions sandbox. Candidate 86 L3 and 47
static Python tests pass locally. No new TPS result until the live job
actually finishes.

## Feature and verification matrix

| Area | Present/verified evidence | Remaining evidence or deficiency |
|---|---|---|
| L1 consensus | Rust BFT voting/locking, weighted strict >2/3 quorum, stake/rotation/slash, 10-validator in-process safety tests, peer sync | Independent operators and fault/failover tests, quorum and epoch authority after membership shrink; no independent mainnet readiness |
| L1 transactions/storage | Ed25519/ML-DSA hybrid transaction and signed module requests, Merkle roots, PostgreSQL/KV, replay prevention, atomic commit, snapshot guards | Full crash/partition soak, independent snapshot certification, persistent execution gas archive |
| EVM | Real deploy/call, ABI and EVM state, gas/receipt tests, BN254 pairing | Ethereum execution-spec differential tests; KZG/BLS precompiles are intentionally unavailable; not full Ethereum parity |
| L1 WASM | Fuel, storage, deploy/call, bytecode and memory limits | Mixed workload stress and cross-version deterministic VM testing |
| DeFi | Token/NFT, DEX, lending, oracle, stablecoin modules with escrow, limits and persistence unit tests | Economic/invariant/property fuzzing, manipulation/liquidation analysis, fixed-point paths, liquidity risk; no real financial value |
| Governance / vesting | Escrow + signer scope, multisig and locked supply, proposal tests | Stake snapshot, voting-power/griefing, timelock and operator key policy decisions; no live governance |
| Bridge | One-way committee-attested EVM deposit, relayer test suite | No trustless source light client, independent committee/HSM proof, audited withdraw contract/relayer; no real funds |
| UBI/GameFi/marketplace | Code paths and selected unit tests, operator/manual UBI gating | Real human-verification provider, GameFi reward/economic and marketplace abuse decisions, no live demand |
| L2 rollups | Embedded Wasmtime VM, state root, escrow, optimistic fraud proofs and adversarial reversion tests | New live L1/L2/L3 CI flow is pending; data availability, exit safety, sequencer decentralization, independent replay and challenge economics |
| ZK/privacy/private contract | Experimental gated code and selected unit tests | No complete independently audited STF/DA circuit or production privacy guarantee; keep disabled by default |
| L3 | Python watchdog, heuristic contract analyzer, dry-run trading bot; 86 candidate unit tests | Watchdog uses L1-reported WASM output, not an independent WASM interpreter; heuristic scans not formal verification, L3 signature path Ed25519 only; trading with real funds untested and not authorized |
| Go sidecar/KMS | Go tests/vet ran in baseline; KMS cross-signing and UBI tests | Sidecar is a module-registry companion, not another authoritative L1; packages without tests/prototype files are not proof of live features |
| Explorer/wallet/SDK | Six local JS suites passed; Go indexer tests in baseline, browser wallet feeds and CLI keyfiles | Real browser/device compatibility, PQ browser/bridge/L3 end-to-end, key recovery disaster drill; no live public host |
| Deployment | Baseline real local proxy and PG boot/restart, four Docker builds, CI deps | Independent multi-host testnet, actual TLS/firewall/rate limit, signed releases/SBOM, operator monitoring and external audit |

## New findings in this batch

- **M-A16-01 — L3 false challenge on pruned history.** The scan began at
  `genesis_root` even when the L2 retained-history watermark was nonzero.
  It could allege a false predecessor mismatch. The L1 independently
  re-executes, so this is not proof of an invalid reversion, but repeated
  signed challenge attempts are harmful. Candidate starts with an
  unavailable anchor in this case, reports explicit coverage limitations,
  and preserves subsequent linkage checks. Regression included.
- **M-A16-02 — L3 replay mismatches.** Python did not mirror the Rust
  1024 KV-write cap, sorted nested JSON keys or UTF-8 rendering; float
  encodings and outside-native-integer JSON numbers can also diverge.
  Candidate mirrors bounded sorted UTF-8 serialization for supported
  values and reports unsupported numeric replay rather than fabricating
  fraud. Python also checks L2 recipient uint128 overflow. The WASM
  execution output remains an input from the node, explicitly reported
  as not independently executed. Regression included.
- **M-A16-03 — concurrent watchdog scans.** Periodic and HTTP scans could
  both pass the same deduplication check before one recorded success.
  Full scan serialization prevents simultaneous duplicate submissions.
  This is process-local; independent multiple watchers still need safe
  idempotent on-chain behavior.
- **L-A16-04 — YAML scalar parser removed indentation/comments.** Static
  checking did not preserve shell script block scalar contents and the
  existing PyYAML equality test actually failed in this local environment.
  Candidate reads raw scalar text, preserves indent and comments, adds a
  direct regression and passes repo-wide PyYAML cross-check.
- **M-A16-05 — benchmark evidence quality and reproducibility.** Legacy
  harness depends on a portable developer-specific Postgres directory;
  previous benchmark used balance delta instead of individual committed
  receipt verification and shared default upgrade state file between
  validators. Candidate adds isolated non-destructive CI database mode,
  separate upgrade-state paths, 4-validator topology, p99 (native is
  approximate), per-node exact success receipts, committed-root/tip
  comparison and strict accounting. Candidate runtime not yet executed.

## Code quality

Formatting was blocking and clean at baseline. Clippy with
`-D warnings` did **not** pass: baseline engine reports 47 diagnostics
for lib, 52 for lib test (overlapping, not additive). Representative
issues: overly complex types / long arguments, dead method or assignment,
doc indentation, unchecked-looking conversion patterns, style and
test structure. Review rather than suppress wholesale. Split the
large consensus/state/RPC modules behind well-tested interfaces,
then promote targeted clippy groups to blocking and track lint debt.
Large files include state.rs (~714 KB), server.rs (~426 KB),
p2p.rs (~286 KB), lending.rs (~205 KB), module_log.rs (~180 KB).
Test count is not code coverage; root tests are partly repeated across
targets. Add branch coverage, property fuzzing and differential reference
vectors; never interpret a clean build as "zero bugs."

## Throughput

Historical native finalized throughput (3 validators, separate databases,
one shared VM) peaked at 55.65 TPS: 2400 finalizations / 43.13 s, 800 per
block over three blocks. This is not independent-host or mixed transaction
mainnet TPS, and client signing occurred outside the timed window.
New CI audit branch job builds release helpers, runs actual L1/L2/L3
scratch flow (WASM execution, valid/invalid fraud challenge, rollback
and rebatch), then attempts 2400 native transfers on 3 and 4 validators,
12s target, 800 distinct senders, strict receipts on all nodes, no real
assets. Reports finalized TPS, p50/p95/p99 and accounting. New number
pending. If a run rejects transactions, stalls or disagrees, report that
as a failed capacity target, not a projected result. Measurements of
mixed EVM/WASM/DeFi, ML-DSA, sustained overload, real networking, latency
and disk growth remain separate work.

## Professional-chain bar

A compelling strength is combining an engineered Rust state machine,
multi-VM and a meaningful opt-in PQ migration; NIST's
[ML-DSA standard](https://csrc.nist.gov/pubs/fips/204/final) is a sensible
primitive baseline, not a certificate for this implementation.
The drawback is breadth: many complex financial, privacy and bridge
features share a young core, increasing the audit surface. Prioritize
the settlement layer, safety, wallets and a credible testnet rather
than racing to publish every feature.

Reference engineering baselines:
[Ethereum smart-contract testing](https://ethereum.org/developers/docs/smart-contracts/testing/)
distinguishes local execution, property testing and independent audit;
[Solana compute-cost guidance](https://solana.com/developers/cookbook/transactions/calculate-cost)
illustrates why heterogeneous transaction throughput cannot be reduced to
simple-transfer TPS. These are methodology comparisons, not claims that
ZaraX matches their capacity, security, ecosystem or decentralization.

## Branding and protocol compatibility

Active-file inventory initially found about 166 files containing the
legacy name (4.7k textual matches, including fixtures, variable names,
RPC methods, env vars, build names and cryptographic domains).
A Bech32 HRP change requires checksum recomputation and translation of
all account/state references; it is not a display-string edit. Rust,
Go KMS, JS wallet/SDK, Python L3 and testnet tools all use the old HRP.
Changing signed domains, genesis state, database schemas, RPC names or
wire protocols may invalidate historical data/signatures and peer
interoperability. Founder is reconsidering the brand; no protocol
namespace, canonical address, key file, economic policy or network ID
is changed by this batch. Keep old material; if a new namespace is
chosen later use a versioned fresh test-only network, cross-language
golden vectors, state/backup migration rehearsals and explicit release
coordination. Do not deploy either naming scheme with real assets.

## Release decision

Mainnet **NO-GO** until independent testnet (10 independent operators
target, 4 protocol bootstrap minimum), sustained failure/recovery evidence,
public RPC operational controls, signed network spec/images, protocol
policy decisions, independent security audit and remediation sign-off.
See [release evidence gates](pre-testnet-hardening-13.md).
