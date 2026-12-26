# Pre-testnet hardening 13 — release evidence and RPC boundary

Base PR #14: merged 13/13 CI, 917 Rust tests passed (15 ignored by the workspace suite; targeted PostgreSQL integration tests separately executed), cargo audit 385 dependencies with 11 permitted warnings and no blocking advisory, pip-audit clean, Docker release build successful. This candidate adds checks and defense in depth; it does not deploy a network.

## Internal changes

- H05: the public proxy forwards POST /, so the node now explicitly allows only implemented public JSON-RPC queries and signed raw submissions for a public-only key. A local faucet, trusted unsigned submission or future unlisted method gets JSON-RPC method-not-available. Internal-key behavior and the intentionally isolated no-key local dev mode remain unchanged. JSON-RPC batch arrays are not implemented; they must fail typed parsing, including arrays mixing allowed and denied methods.
- Initial live Caddy test caught a pre-existing proxy rule bug: combining a deletion and a set for x-api-key stripped the injected credential, so even a public read was denied. Use only the bare set, which replaces incoming values per [Caddy header documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers), while still deleting x-nusa-internal. The same live test must prove public read success and rejection of a supplied operator key on restricted methods before merge.
- CI scratch Postgres boot test exercises the actual node HTTP listener, distinct internal/service/public keys, a structurally valid scratch snapshot, control/restore rejection, signed-request header spoof denial, mixed batch parsing, CORS and WebSocket handshake. The Caddy test uses the committed rules with only loopback address/upstream substituted, public key injection, and no real DNS, HTTPS issuance, secrets or deployment. Denied attempts must preserve the committed tip and sender balance. The official [Caddy 2.11.9 release](https://github.com/caddyserver/caddy/releases/tag/v2.11.9) binary is SHA-512 verified using the [official image recipe](https://hub.docker.com/layers/library/caddy/2-alpine/images/sha256-fc9cbc100585871d18d4e451cca7021785c90a7006087427ae5ceb3e4efe6424); this is a test tool only, not release-image certification.
- M12/H06: explicit testnet/mainnet network-and-chain-ID mismatch refuses startup before state opens. Existing chain identifiers and economics unchanged. Validator preflight accepts the existing testnet ID, requires an agreed test-only genesis hash, verifies local backup MAC shape and required multisig configuration, preserves existing key/env files. Use separate fresh database/volumes and credentials. No actual network spec, signing keys or new genesis created.
- Mesh probe: requires canonical Bech32 identities, distinct operator-local credentials, independently supplied expected configuration/genesis hashes, peer-reported healthy epoch authority and stable distinct node identities. Reject observed per-node regressions and conflicting partial observations even if another tip moves. No redirect/proxy credential forwarding; no actual secrets in report. Convergence of the listed validators is not proof of ownership independence or fault tolerance.

## Release gates

| Gate | Evidence required; status |
| --- | --- |
| Code/CI dependency gate | Exact release commit, required jobs and logs, no blocking cargo/pip findings, allowed warnings reviewed; candidate CI pending. Image reachability/SBOM and independent audit separate. |
| Test-only network spec | Signed agreed chain 1313376901, genesis and config hash, canonical ordered validator addresses, roles, three vesting signer sets, thresholds and founder test address, release hash. Not created/signed. Do not use mainnet keys or assets. |
| Independent operators | At least ten independently operated test hosts, private RPC via authenticated tunnels, individually generated secrets/keys/backups, separate test DBs; no provisioned roster or live network evidence. |
| RPC | Scratch real direct/proxy regression in CI; still verify actual host firewall, TLS, origin policy, header injection, rate limits and external access before public exposure. No public host tested by this candidate. |
| Consensus and availability | Mesh match on at least three advancing finalized heights with pinned expected identity; then controlled isolated fault tests (offline/rejoin, minority partition, quorum recovery, conflicting votes, epoch rotation and restart) with independent operators. Capture actual committed hashes and roots, no false readiness from one shared host. |
| State recovery | Restart/crash during commit, Postgres/KV consistency, replay and nonce durability, sequential block catch-up; certified snapshot cross-operator authentication unresolved. Never share snapshot MAC secrets. |
| Capacity and economics | Sustained mixed-transaction finalized throughput, p50/p95/p99 inclusion, CPU/RAM/disk/network and adversarial fairness on independent hosts, exact emission/supply invariant. Fees, chain ID and 19M cap unchanged. |
| Cryptography and integrations | Full client/validator/bridge PQ compatibility, historical keys retained until safe recovery and migration verified; one-way committee bridge and external source authenticity, stablecoin fixed-point ingress, governance, rollup/DA/exit safety unresolved. No real asset use. |
| Operational release | Build provenance, immutable image digests, signed artifacts/spec, restore rehearsals, operator security, monitoring/incident response, independent audit and remediation sign-off. Not yet verified. |

Run the existing mesh tool only on the explicitly agreed testnet, using the documented private manifest and expected hashes from that spec. Do not run fault injection against production or a publicly exposed RPC. Audit closure is based on verified evidence, not test count. Mainnet remains NO-GO.


### Local logical database and watchdog-journal recovery rehearsal

In a clean development checkout with no inherited live configuration or
`.env`, build the scratch node and replay worker and use the existing
isolated local audit wrapper:

```bash
cargo build --release --locked --bins
python3 scripts/audit_local.py --pg-bin /path/to/postgres/bin --profile release --stage recovery
```

This explicit stage creates a fresh password-authenticated loopback-only
PostgreSQL cluster, runs the existing synthetic L1/L2/L3 audit, records the
committed tip and state root, native balances/sequences, full retained L2
rollup and two actual finalized fraud-proof receipts, stops the source
scratch node, and creates a private logical PostgreSQL archive. The
archive is restored in a single transaction into a new empty database
inside that same disposable cluster; the target must be empty and report
the exact temporary data directory, loopback port and database name. No
restore-over-existing, drop,
or production database option is provided. The restored node is booted
and the same evidence is compared exactly. It is stopped, and the
original scratch database is booted and checked again. Separately, the
closed synthetic watchdog journal is copied to a new private SQLite
file using the SQLite backup API. The copy must retain both exact real
scratch challenge reservations and receipt observations, reject a
duplicate local reservation and a different chain fingerprint, and leave
the original journal unchanged. No client or live watchdog signs from
the restored journal. All credentials,
temporary database content and the archive are synthetic and the scratch
cluster is removed by the wrapper. Never point this test at a running
network or reuse real keys.

This is a local, clean-shutdown rehearsal for the database and synthetic
watchdog journal. It is not crash-consistent WAL/PITR verification,
independent-host recovery, encrypted offsite backup evidence, production
operator key/upgrade-state/journal recovery, recovery of a live watchdog's
pending submission or nonce state, cross-operator snapshot authentication
or applicable mainnet approval. These require separate reviewed exercises and evidence.
