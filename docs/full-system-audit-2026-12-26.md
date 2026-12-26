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
require the dedicated GitHub Actions sandbox. 86 L3 and 47 static Python tests passed locally. PR #16 merged after all
14 CI jobs passed on exact head `c2b5e215216271118662eb5095618dfce6a39b31`; see runtime evidence below.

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
| L2 rollups | Embedded Wasmtime VM, state root, escrow, optimistic fraud proofs and adversarial reversion tests | Live L1/L2/L3 CI flow passed; data availability, exit safety, sequencer decentralization, independent replay and challenge economics |
| ZK/privacy/private contract | Experimental gated code and selected unit tests | No complete independently audited STF/DA circuit or production privacy guarantee; keep disabled by default |
| L3 | Python watchdog, heuristic contract analyzer, dry-run trading bot; 86 unit tests | Watchdog uses L1-reported WASM output, not an independent WASM interpreter; heuristic scans not formal verification, L3 signature path Ed25519 only; trading with real funds untested and not authorized |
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
  comparison and strict accounting. PR #16 runtime passed with 2,400 exact receipts per topology, as documented below.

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
assets. [PR #16 exact runtime job](https://github.com/alejandrozahran-cyber/Nusachain1.0/actions/runs/51839099691/job/160265459085) passed on a single shared runner with 4 logical Intel Xeon 6975P-C CPUs and 15,700 MiB RAM. Separate Postgres databases, 800 sender pool, concurrency 100, 12 s target; 2,400/2,400 successful finalizations in each scenario, 3 blocks, 800 tx/block, zero rejected/failed/unresolved and all per-node receipts and committed roots matched.

| Validators | Elapsed | Finalized TPS | Block interval | Approx p50 / p95 / p99 |
| --- | --- | --- | --- | --- |
| 3 | 41.84 s | 57.36 | 13.946 s | 14.255 / 14.805 / 14.859 s |
| 4 | 40.72 s | 58.94 | 13.574 s | 11.564 / 16.730 / 16.791 s |

Latency is estimated from per-transaction polling. Per-node receipt verification is outside the timed window; data is not independent-host throughput. Runtime also passed actual Wasmtime `ok:42`, honest-batch no challenge, bogus proof refused, fake root dry-run nonmutation, signed L3 proof accepted, only dishonest batch reverted, and repaired batch root matched.

If a run rejects transactions, stalls or disagrees, report that
as a failed capacity target, not a projected result. Measurements of
mixed EVM/WASM/DeFi, ML-DSA, sustained overload, real networking, latency
and disk growth remain separate work.

## Further financial/runtime coverage (follow-up candidate)

- **High-risk EVM source-offset bug found:** CALLDATALOAD and
  CALLDATACOPY/CODECOPY/EXTCODECOPY used unchecked native-index
  addition near the platform integer limit. Debug overflow could halt the
  process; wrapping in optimized builds could incorrectly read from the
  beginning of bytecode/data rather than zero-fill. This is a potential
  cross-build determinism/availability problem, not an observed exploit.
  Candidate uses checked slices for zero-padding, and preserves the
  strict [EIP-211](https://eips.ethereum.org/EIPS/eip-211) returndata
  bounds even with zero length. Tests cover 64/256-bit huge offsets,
  partial source and strict retval failure. Rust execution and audit CI
  pending, no claim of complete EVM parity.
- Targeted lint cleanup: remove unused legacy-only private receipt writer
  (legacy reader retained); elide needless lifetime, remove avoidable
  clone/allocation and fallible integer conversion, use stable reverse
  sort keys, explicit cache Default, correct misplaced docs and number
  literal grouping, restrict test-only count assignment to tests. No
  blanket lint silencing. Actual post-change Clippy count pending.


Add a four-validator, separate-Postgres, loopback-only scratch workflow:
signed token transfers/allowances/replay and failure receipt, DEX liquidity
and slippage accounting, three-signer oracle and lending collateral /
repayment, stablecoin full mint/burn, NFT marketplace, synthetic
committee-attested bridge deposit with nontrivial Merkle proof and replay
refusal, queued-only withdrawal, proposer escrow/cancel, GameFi registration,
EIP-1559 contract deployment/call/storage/log receipts with read-only
simulation, and restart of one validator. Every accepted/failed module
operation must return an identical finalized receipt across all four,
plus matching committed root/tip. Public deterministic scratch seeds
only; no external EVM RPC, real asset, vault release, or mainnet. The
new scenario must actually pass CI before claiming these live checks.
Coverage is a finite set of scenarios, not a certification of every
financial path.

[PR #17 second runtime attempt](https://github.com/alejandrozahran-cyber/Nusachain1.0/actions/runs/51845117222/job/160284665573)
passed the L1/L2/L3 scenario and the complete four-validator financial
scenario, including exact 38 module receipts after restart and two
EIP-1559 transactions. The 3-validator native benchmark finalized all
2,400 transactions in 44.78 s (53.6 TPS), with all receipts matching,
on a shared 4-vCPU AMD EPYC 7763 runner. The four-validator benchmark
was interrupted by a null RPC balance response; no four-validator TPS
result exists for that attempt. The node can intentionally return
JSON-RPC -32005 while committed state is busy, but the earlier harness
discarded the error before converting the balance to an integer, so the
specific error code in that attempt is unknown. Candidate now retries
only explicit -32005 for committed read methods, with bounded time,
logged reasons, fail-closed errors and unchanged receipt/accounting
checks; retry delays remain inside the timed window. This interrupted run was historical; strict validation subsequently passed.

Final PR #17 run: [14/14 checks](https://github.com/alejandrozahran-cyber/Nusachain1.0/actions/runs/51847856185), runtime job [160293491968](https://github.com/alejandrozahran-cyber/Nusachain1.0/actions/runs/51847856185/job/160293491968). Exact tested head `bf2a5da8a48ae45a7ca0aeea0eb1ea1c2aabb581`, merged main `01d10ece18677cf47dc61d6c2d35d565872c81a5` (identical tree).
922 Rust tests passed, 15 ignored, no failures; 86 L3 tests, 53 script tests; Clippy advisory 19 library/23 test diagnostics. 38 replicated module receipts restored after restart and cross-layer flow passed. Native finalized TPS: 3 validators 55.91 (2400/42.923 s); 4 validators 56.85 (2400/42.214 s), all receipts matched, zero rejected, failed or unresolved. Shared 4-vCPU AMD EPYC 9V74 Actions host, separate PostgreSQL databases, not an independent testnet or mainnet.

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

## Follow-up audit: local repeatability, public surfaces and UBI

A dedicated local harness (`scripts/audit_local.py`) starts a fresh,
password-authenticated PostgreSQL cluster bound to loopback on an OS-selected
port, creates only audit-prefixed databases, and stops/removes its own scratch
cluster. It refuses a checkout containing `.env` or inherited live settings;
CI's separate scratch-only guard remains intact. Build with
`cargo build --locked --bin nusa-node --bin gen_nusa_tx --bin sign_module_request`
then run each `--stage layer`, `--stage financial` and `--stage tps` with
`python3 scripts/audit_local.py --pg-bin /path/to/postgres/bin --profile debug`.
Optimized benchmarking instead needs a release build and `--profile release`.
The debug profile is a functional check, not comparable with release TPS.

The UBI pool preview previously computed funding capacity from a new split
rather than today's locked amount, and could claim capacity below the minimum
payout. The read-only pool response now exposes exact `claim_amount_preview`
and `claim_amount_locked_today` and computes funding capacity with the active
amount and floor. The actual reward, consensus state, cooldown and verification
policy are unchanged. UBI requires operator-approved identity by default; the
wallet can sign an address-only claim after a fresh verified/eligible status
check, never self-register or submit an invented identity proof. The new
`ubi-verifier/` staging-only World ID v4 foundation checks a signed request
context, wallet ownership, expected provider/action/environment and atomically
rejects reused nullifiers in SQLite. Official IDKit hash vectors match; tests
use synthetic provider responses. Actual provider registration, credentials,
end-to-end proof verification and a dedicated consensus-validated enrollment
role are required before public automatic verification can be enabled. The new financial flow
checks unverified rejection, operator-approved synthetic registry, exact payout,
repeat rejection and cooldown, with identical committed receipts; verification
and amounts are dummy test data, not real user enrollment or payouts.

Browser wallet and explorer improvements are scoped to signed/available
protocol actions and public read-only data, with unavailable actions marked
honestly. See the follow-up PR for exact test results; no mainnet readiness claim.

### UBI replicated receipt divergence (PR #18)

The first full runtime attempt reproduced a concrete bug: all four validators
returned the same unverified rejection and operator-approved test identity, but
the successful UBI claim returned unequal `/module/op` receipts.
[Failing CI runtime evidence](https://github.com/alejandrozahran-cyber/Nusachain1.0/actions/runs/51920736679/job/160527116439). The Postgres `transfer_balance` returned a
wall-clock/random reference after the debit; the in-memory path used a different
non-unique hash. The replacement derives the internal movement reference from
length-prefixed addresses, amount and committed pre-debit sender nonce under
the same lock. Existing `transaction_hash` in UBI response is a legacy name
for this reference, not a native transaction hash or a new signed transaction.
The balance, amount, fee, nonce increment and UBI rules remain unchanged.
Tests check backend-independent identity and distinct repeated transfers plus
speculative rollback/re-apply. The four-validator exact receipt equality gate
remains strict. This fix is not validated until fresh runtime CI completes.
