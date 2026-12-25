# Pre-testnet hardening 12 — consolidated candidate

Base: PR #13 merged with 13/13 checks, 910 Rust tests, real PostgreSQL boot/restart and dependency scans. This batch combines compatible audit remediations in a single candidate rather than running the full pipeline per change. All changes require CI/review before merge.

## Implemented in this candidate

- **M06 row delta:** per-entity module and EVM row updates and deletions now share one storage mutation (memory/KV lock or disjoint PostgreSQL data-modifying statement). Existing overlapping write/delete keys retain deletion priority and duplicate surviving writes fail before mutation. Tests cover PostgreSQL error rollback, overlap and ambient rollback. The caller must still serialize computing the delta.
- **H09 admission:** 64 MiB local pending-transaction retained-buffer admission budget plus existing count cap; one queue/index/charge lock, no duplicate stored transaction object, all removal paths release charges. Pending RPC queries clone at most the specific transaction. Per-authenticated-connection gossip count/byte windows plus committed balance, nonzero fee and stale sequence checks reduce unfunded relay traffic. Future sequences remain admissible; not a new consensus validity rule. This does not bound total RSS, global peer CPU or sybil traffic.
- **M05 gas accounting:** block transaction order follows its finalized payload if available; sum retained actual EVM gas and cumulative gas in that order, native EVM gas is zero. A pruned receipt, an EVM-style transfer handled through the native path without a receipt, or unavailable historical metadata yields null rather than invented gas. Older rows without a payload cannot establish multi-tx cumulative order; exact historical gas for all transactions would require durable execution metadata. Receipt lookup batches requested retained rows instead of loading all retained EVM receipts. Fixed fee, block gas reservation, and existing execution rules are unchanged. Mixed native/deploy/revert/pruning regression.
- **H04/epoch history:** a certified snapshot cannot insert or replace locally uncommitted epoch authority; epoch records are generated after the certified state root. Snapshots at epoch boundaries require sequential block sync, and existing historical records must match exactly. Signed regression injects a future record into an otherwise valid certificate/MAC. This is a coordinated pre-testnet handshake policy upgrade, not proof of independent checkpoint trust. MAC remains a backup/controlled-recovery trust requirement; do not share a node's key.
- **H06/L01 startup:** restore module/WASM state and rollback hooks before starting execution/network tasks. Truthful pre-mainnet startup messages, no guaranteed UBI payout or production certification claims. Existing production BFT startup and block time floor remain.
- **M10/L04 backing arithmetic:** stablecoin rebalance expansion backing cap uses checked conservative integer USD-e9 valuation and the existing 150% ratio, with floor and overflow tests. Existing price source/peg signal, 1% expansion/contraction step, supply cap and fee policies unchanged. Float ingress/peg decision and other DeFi arithmetic still require end-to-end review.
- **M15 input:** CLI raw seed import defaults to a hidden terminal prompt; interactive BIP39 import no longer echoes the phrase. Legacy explicit inline seed remains available with exposure warning and a test using synthetic fixtures. No key migration or deletion.

## Audit status and remaining release gates (conservative)

| Finding | Current status |
| --- | --- |
| H01 dependency audits | Blocking CI cargo/pip, previous scan no blocking findings; image/SBOM/reachability review remains. |
| H02 consensus/local nonce isolation | Namespace and root/snapshot commitment implemented; external multi-node replay tests remain. |
| H03 snapshot lock ordering | Scoped regression implemented; crash/recovery and soak remaining. |
| H04 independent snapshot trust | Certified header, local epoch and new history guards; per-node MAC trust and cryptographic transition proof unresolved. |
| H05 public/admin RPC | Key separation and allowlist, live proxy/direct RPC adversarial test remaining. |
| H06 production consensus | Static minimum and committed epochs, startup order; independent operators, dynamic minimum/liveness and emission invariant still need verification. |
| H07 database restart | Existing real PostgreSQL tests green at base, verify candidate. |
| H08 committed isolation | Guarded major paths; full isolation/load/concurrency verification remains. |
| H09 budgets | Snapshot and candidate mempool/gossip limits, still need global/per-signer fairness and adversarial resource measurements. |
| H10 gas/fees | Declared block gas cap and actual RPC accounting where retained; fixed fee economics intentionally unchanged, fee redesign requires approval. |
| M01 quorum | Strict >2/3 static/fallback and weighted tests; independent partition/equivocation/rotation tests remain. |
| M02/M03 bridge | Relayer preflight/cursor fix, committee trust/remote signer, source authenticity and real-asset safety still unresolved. |
| M04/M06/M07 storage | Consistent snapshot export, atomic row delta candidate, genesis fail-closed; crash-atomic restore/failure and cross-backend soak remain. |
| M05 gas | Actual retained receipt totals/cumulative and explicit unknown, durable historical execution metadata still needed. |
| M08 nonce growth | Do not prune consensus replay history. A local TTL needs persisted timestamps/clock safety/coordinated auth-window policy. |
| M09 governance | Voting power snapshots, quorum, timelock and sybil policy require design decision and adversarial testing. |
| M10/L04 finance | Checked rebalance backing cap candidate; migrate entire oracle ingress and all monetary paths to specified fixed-point/checked arithmetic. |
| M11/M12/L03 images/spec | Non-root and config gates, immutable digest/SBOM/signed network spec and real validator deployment still required. |
| M13/M14 rollups/privacy/ZK | Experimental, not full state transition proof; DA, forced exit and independent challenge availability require protocol design/audit. |
| M15 wallet | Hidden input candidate; signed distribution, backup/recovery and cross-client verification remain. |
| L01/L02 docs | Updated logs and validator bootstrap guide; continue checking source-of-truth docs. |
| D01–D08 design gaps | PQ migration partial, operator UBI not personhood, EVM not full parity, one-way bridge, watchdog not consensus AI, experimental DeFi/GameFi risks, explorer recovery, independent-host benchmark/soak. |

No deployed public testnet/mainnet, no real asset transfers, no change to chain ID, 19M cap, reward schedule or fee policy. Do not remove legacy key files. Mainnet remains NO-GO until independent multi-operator tests, security review and the explicit remaining design/operational gates are satisfied. CI passing is necessary, not equivalent to external audit.
