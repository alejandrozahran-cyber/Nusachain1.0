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
