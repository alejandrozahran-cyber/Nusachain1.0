# ZaraX External Validator Kit

Operator kit for running an external ZaraX BFT validator node (pre-mainnet: no live network yet; do not run with real value).
This profile intentionally excludes dev services (`faucet`, `l3-ai`, public Postgres ports, and `TRUSTED_RPC`) and enables permissionless Top-N validator rotation, auto-liveness tracking, P2P Peer Exchange (PEX), sentry isolation, and fast state-sync snapshots.

## 1. Prerequisites

- Linux host with Docker Engine & Docker Compose v2 (`docker compose`), Python 3, and Rust/cargo in a trusted full checkout for local key derivation/preflight.
- At least 4 CPU cores, 8 GB RAM, 100 GB SSD
- Ports:
  - `30303/tcp` open to peers (or restricted to sentries if `PRIVATE_PEERS_ONLY=true`)
  - `8545/tcp` bound strictly to `127.0.0.1` (access via SSH tunnel or internal monitoring only)

## 2. Generate Keys & Validate Config

```bash
cd validator-kit
chmod +x init-validator.sh
./init-validator.sh  # requires Rust/cargo from a full checkout; placeholder keys are never written
```

This creates:
- `validator-kit/keys/validator-key.json` (`0600`) with two independent keys and **two distinct public addresses**:
  - `consensus_address`: the actual current **Ed25519-only BFT validator** identity. Use this for `NODE_ID`, `VALIDATORS`, staking, voting and unjail.
  - `hybrid_account_address`: the native v4 Ed25519 + ML-DSA-44 receiving account. It cannot sign BFT votes or substitute for the consensus address.
  - The manifest stores both seeds locally. Back it up securely. `VALIDATOR_PQ_PUBKEY` in the environment is only public metadata; the current consensus runtime does not use it for signing.

The initializer never overwrites keys or an existing `.env`. The local cryptographic preflight recomputes **both** public keys and addresses from the seeds without printing them. An existing legacy manifest's `address` field meant the hybrid account, not the BFT identity; the file is preserved and an incorrect hybrid `NODE_ID` is refused. After reviewing backups, manually use the reported Ed25519 consensus address in the local config; coordinate any change to the network-wide `VALIDATORS` list with the other operators. Do not regenerate, rename or delete working keys. If `.env` exists and the key file is missing, restore the backup; the initializer will refuse to generate a replacement. A fresh kit requires a secure non-symlink key directory and private file modes.
- `validator-kit/.env` (`0600`) with randomized `POSTGRES_PASSWORD`, `RPC_API_KEY`, and `NUSA_SNAPSHOT_MAC_KEY`.

Edit `validator-kit/.env` to set:
- `NUSA_NETWORK` and `NUSA_CHAIN_ID`: for the independent testnet use **testnet / 1313376901** together and an agreed canonical `NUSA_GENESIS_HASH` from the test-only network specification. The existing mainnet pair is mainnet / 1313376900; do not run it before launch approval. The initializer refuses a crossed pair. Use a new checkout with distinct Compose project/volumes, fresh test-only addresses and credentials, never mainnet/dev database files or real keys.
- The node verifies the configured genesis identifier against the immutable stored height-zero record. Snapshot imports retain the original local genesis identity while pruning intermediate history. A legacy snapshot-pruned database that has already lost height zero must not be auto-repaired from a current environment string. Keep the old storage intact; recover into a new correctly configured scratch/test deployment using reviewed trusted snapshot/backup evidence. No automatic migration or deletion is performed.

- `NUSA_UPGRADE_ADMIN_PUBKEY` (**required before first boot**): the canonical 64-hex Ed25519 admin public key from the Founder/network operator — the node refuses to start in production (mainnet default) without it; `--check-only` validates the format
- `VALIDATORS` (**required before production boot**): the identical ordered list of at least four distinct canonical **Ed25519 consensus** genesis validator addresses from independent operators, not hybrid v4 account addresses. The shell preflight checks shape and uniqueness; the node also checks the checksum and configured validator limit. Do not use dummy addresses.
- `NUSA_DEV_FUND_MULTISIG_SIGNERS`, `NUSA_FOUNDER_MULTISIG_SIGNERS`, `NUSA_COMMUNITY_MULTISIG_SIGNERS`, corresponding thresholds (2–128, default 3), and `NUSA_FOUNDER_ADDRESS`: agree on test-only public addresses/thresholds before genesis; the node refuses production/testnet boot without complete configs. The kit validates shape, distinctness and sufficiency; Rust validates checksums. Never share private signing keys.
- `NUSA_SNAPSHOT_MAC_KEY`: independent random 32-byte hex backup key generated locally by the initializer; must not be shared across operators.
- `SEED_PEERS` / `P2P_PEERS`: operator-supplied comma-separated numeric `IP:30303` or `hostname:30303` list. DNS is resolved only at startup and distinct A/AAAA addresses are used, bounded to eight results per hostname. Unresolvable or malformed explicitly configured endpoints cause a startup error; fix DNS/config rather than silently starting disconnected.
- `P2P_ADVERTISE_ADDR`: an optional public numeric `IP:30303` or `hostname:30303`. Use one hostname resolving to the advertised node IP, with a matching listen IP family. A hostname is resolved once at startup; restart after changing its DNS. `P2P_LISTEN` remains a numeric bind address.
- Optional sentry settings (`SENTRY_MODE`, `PRIVATE_PEERS`, `PRIVATE_PEERS_ONLY`). Keep private allowlist addresses numeric; public DNS never controls this allowlist.

### Planned ZaraX validator domain (not live)

Founder selected `zahran.live` and **ZaraX** as final public branding. Reserve
`validator.zahran.live:30303` as a proposed public **sentry/seed** endpoint,
not a private validator signing node. No DNS record, server, or reachable peer
has been verified; this is not a running endpoint or a default peer. Leave
`SEED_PEERS`, `P2P_PEERS`, and `P2P_ADVERTISE_ADDR` blank until a testnet sentry,
its independently verified public IP, and the signed test-only network spec
are ready. Then add a DNS-only A or AAAA record in the domain's authoritative
DNS, matching TCP port 30303 through the sentry firewall; confirm resolution
and a ZaraX handshake on the testnet before sharing the endpoint. Never expose
Postgres, private RPC, or signing keys. Do not change the existing wallet
subdomain or root domain records for this work. Canonical `nusa1…` addresses,
chain IDs, signatures, and other existing protocol namespaces remain unchanged.

Re-validate configuration before starting (runs the actual local Rust key verifier; no network or on-chain transaction):

```bash
./init-validator.sh --check-only
```

The kit accepts a deliberately narrow, literal dotenv format: one unique uppercase
`KEY=value` assignment per line, or a blank/comment line. Quotes, interpolation,
inline comments, duplicate keys, leading/trailing value whitespace and Compose
control directives are refused, without printing the value or rewriting files.
Use the initializer's URI-safe PostgreSQL password format; bare database/user
identifiers are required because the Compose template constructs a database URL
and a shell healthcheck. If an existing config uses a different format, retain
your backups and review it locally rather than regenerating credentials.

Run the preflight and any separately authorized Compose command from the same
`validator-kit/` directory and unchanged exported environment, with only this
Compose file and its checked `.env` (explicit `--env-file .env` if needed).
[Compose interpolation uses exported shell variables ahead of dotenv](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/);
the preflight refuses relevant exported variables and alternate-file controls.
It cannot guarantee that a later command uses the same files, environment or
project; do not bypass preflight via additional files or command-line overrides,
and do not print resolved Compose configuration containing credentials.

The current validator kit deliberately refuses `NUSA_REQUIRE_PQ=true`. This flag governs native/module signatures, not BFT. Existing Ed25519 validator operations, legacy transaction history, and equivocation evidence need a reviewed versioned activation and compatible clients before enforcing it. Hybrid v4 transactions are supported with the default policy; do not switch the flag on merely because a manifest contains a PQ key.

For release evidence, plan at least ten independently administered validators with separate hosts, credentials and backups. Four is the protocol's minimum bootstrap threshold, not sufficient proof of a decentralized production deployment. Use [the readiness gate](../docs/pre-testnet-hardening-13.md) before any launch.

## 3. Bootstrap and Certified Snapshot Limitations

For independent pre-testnet validators, synchronize finalized blocks from
the configured trusted peers. Each installer generates a distinct
`NUSA_SNAPSHOT_MAC_KEY`; a certified snapshot exported by another node
will not pass the local backup MAC verification by default. Do not
distribute the local backup key to unrelated peers to work around this.

Certified import still requires a complete state-bound quorum certificate,
a valid MAC, the same chain and a strictly newer tip. Epoch records are
derived after the certified post-state root and must match the locally
committed epoch history exactly. A snapshot containing a derived next
epoch at the final block of an epoch is intentionally refused; synchronize
the boundary block instead. A missing local historical record also
requires block sync. The P2P fast-sync mechanism is experimental and can
fall back to sequential block sync; independent-secret snapshot
authentication and a proof of epoch transition authority remain release
gates. Treat snapshots as operator-controlled recovery material, not a
trustless bootstrap protocol.

## 4. Sentry Node Isolation

For high-value validators, keep your validator off the public P2P mesh:
- **Sentry nodes:** set `SENTRY_MODE=true` and `PRIVATE_PEERS=<validator_ip>`, exposing `30303` to public peers.
- **Validator node:** set `PRIVATE_PEERS_ONLY=true` and `PRIVATE_PEERS=<sentry1_ip>,<sentry2_ip>` so only your sentries can connect inbound. Invalid frames or PEX spam automatically increment peer misbehavior scores and ban/disconnect offending peers.

## 5. Staking, Top-N Rotation & Unjailing

- Every `EPOCH_BLOCKS` (default `100`), the network selects up to `MAX_ACTIVE_VALIDATORS` (default `50`) non-jailed, non-suspended validators with `stake >= MIN_VALIDATOR_STAKE` (default `1000000000000000` base units = 1000 ZRAX; production networks clamp lower values up to the default), ordered by `(stake DESC, address ASC)`. The static `VALIDATORS` set is merged with qualifying stakers and is only replaced once at least 4 stakers qualify and there are at least as many stakers as static validators, so a single staker cannot take over the set. Effective voting weight is capped at 1/3 of total effective weight, so no single validator can finalize alone when the set has more than one member.
- Consensus minimum block time: `NUSA_MIN_BLOCK_TIME_SECS` (canonical `12`, production floor `12` — batch 71 Founder-locked; env cannot lower it in production). A block timestamp must be at least parent + this value; this bounds emission (era-0 reward 5 ZRAX/block, halving every 1,400,000 blocks, BFT validators only — PoW mining disabled, `MINING_MODE` refuses startup). Changing it changes the consensus config hash, so all peers must agree before genesis/public testnet.
- Peers exchange a consensus config hash in the P2P hello handshake (epoch, min stake, max validators, min block time, block limits, governance quorum, executor mode, UBI operator-verify, static validator set, chain/genesis). The count quorum is strictly greater than two thirds (3 of 3, 3 of 4, 5 of 6, 7 of 10); this policy is included in the config hash. Upgrade all pre-testnet validators together. Later epochs require a locally committed boundary and complete positive active weights; missing or invalid records halt consensus rather than fall back to live stakes. Inspect `epoch_error` in `/p2p/status` and synchronize or investigate the committed state; do not delete data. Mismatched peers are rejected at connect time; compare `config_hash` in `GET /p2p/status` when a peer will not connect.
- Stake using signed `POST /validator/stake` (see `src/bin/sign_module_request.rs` or `wallet-app/`).
- If your validator misses more than `LIVENESS_MAX_MISSED_PCT` (`50%`) of blocks within `LIVENESS_WINDOW_BLOCKS` (`100`), it is automatically marked `jailed = true` without slashing stake and removed from quorum on the next epoch.
- Once your node is healthy again and `UNJAIL_COOLDOWN_BLOCKS` (`50`) have passed since jailing, submit a signed transaction from your validator address (`NODE_ID`) to `POST /validator/unjail` with body `{"validator":"nusa1..."}` to re-enter active set eligibility.


## 6. Independent testnet convergence and soak evidence

The four bootstrap validators are not the independent-ten-operator release
gate. After test-only hosts, private RPC tunnels, distinct operator keys and
agreed genesis/config hashes have been independently verified, use the
[read-only mesh probe and optional full-duration soak](../docs/pre-testnet-hardening.md)
to record matching finalized commitments and progress. It rejects mainnet
and does not submit load, certify independence, or approve release. Keep
evidence and operational credentials private; no real assets or public
validator RPC exposure are required for the test.
