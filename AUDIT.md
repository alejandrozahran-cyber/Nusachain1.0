# ZaraX — internal audit (batches 83–85)

Date: 25 Dec 2026. Head before: `868b099` (batch 82).
Scope: consensus/BFT, supply invariant on every mint path,
escrow-vs-ledger restore checks, EVM, module-state rows,
wallet/explorer/airdrop honesty, API auth/rate limits,
secrets/personal data in repo + history surface, and
documentation claims vs reality.

**This is an internal audit, not an external security audit.**
No external audit has been done, the public testnet is OFF, and
gates 1–2 are proven in-process only (see `ROADMAP.md`). Nothing
here certifies the chain for real value.

## Findings fixed in batch 83

1. **Documentation claimed stale/false state (public-repo risk).**
   README said "Zarax", ~149 TPS and ~50,000 TPS, 801 tests, and
   "EVM not yet wired"; TOKENOMICS distribution table summed to
   ~17M (missing community 2M row, UBI share 320k from the old
   16M emission), called the implemented multisig "planned, does
   not exist yet", and pointed at a deleted roadmap;
   validator-kit said halving 1,600,000 and "in production";
   CONTRIBUTING had a broken README link. All corrected to
   batch-80/82 reality (ZaraX, 15.73/24.84/34.48 finalized TPS,
   2+1+2+14=19M, EVM wired, KZG/BLS fail-closed).
2. **Root documentation sprawl:** 115 Markdown files at root
   (111 historical records incl. a superseded "PRODUCTION READY"
   audit report). Consolidated to 8 core files; history archived
   under `docs/archive/` with a do-not-quote warning, nothing
   deleted. Broken links in kept docs: none after the move
   (checked mechanically).
3. **Explorer address page omitted WZRAX** although the token
   balance backend serves it (wallet already showed it). Added,
   unknown stays unknown. Drawer gained a Share deep-link button
   (http/https origins only), address history and the tx table
   gained show-more pagination instead of silent truncation, and
   the validator table gained an address/status filter with an
   honest empty state.
4. **Web wallet history truncated silently at 30** and hashes
   could not be copied. Added show-more pagination and copy-hash
   buttons (local + on-chain history).
5. **Code quality:** `cargo fmt --all` applied (75 files had
   drifted; formatting only) and the CI fmt step promoted to
   blocking. True unused imports removed. Clippy: see
   Verification.
6. **Branding:** user-facing "Zarax" → "ZaraX" in docs, CI name,
   CLI wallet help/keyfile warning, `web3_clientVersion` and RPC
   banner. Internal identifiers unchanged (see below).

## Verified sound (no change needed)

- **Supply invariant:** native mint paths are genesis buckets
  (5M inside the cap), BFT block reward (`capped_block_reward`),
  and the dev faucet (`mint_with_cap`, forced off in
  production/mainnet/testnet/multi-validator). PoW miner entry
  points refuse fail-closed. Restore rejects
  `total_minted > MAX_SUPPLY`, burned > minted, and genesis
  buckets above/below their totals.
- **Consensus:** weighted quorum is strictly >2/3
  (`floor(2*total/3)+1`), Tendermint locking + equivocation
  evidence; gate tests cover 10-validator identical roots,
  offline boundaries and equivocation exhaustively — in-process.
- **Escrow vs ledger:** restore-time coverage checks with
  phantom-state rejection tests exist for DEX, marketplace,
  GameFi, lending, stablecoin, bridge, token, rollups and the
  shielded pool (batches 59–70).
- **EVM:** wired to replicated state; CREATE/CALL family,
  precompiles incl. BN254 pairing; KZG `0x0a` and BLS12-381
  `0x0b..=0x11` fail closed (recognised, charged, call fails).
- **Module rows:** all replicated modules persist per-entity
  rows with legacy-blob migration (rows win over a stale blob);
  only local-only `wasm-storage` remains a blob, by design.
- **API security:** signed module requests (actor-bound,
  replay-protected nonces, chain-id binding), constant-time API
  key comparison, sensitive endpoints fail closed without
  `RPC_API_KEY`, body-size cap before parsing, connection cap,
  compute/proof semaphores with 429, CORS allowlist, websocket
  origin + API-key gate. Explorer backend: per-IP token-bucket
  rate limit, security headers, CSP in both frontends.
- **Airdrop honesty:** no eligibility backend, no claim button,
  no promised amounts in explorer or wallet; checker reports
  only facts it read. Unchanged — criteria are a Founder call.
- **Secrets/personal data:** pattern scan of all tracked files
  (AWS/GitHub/Slack/JWT/private-key blocks) clean; no
  `.env`/key/credential filenames in git history; `.env.example`
  secret values are empty; no personal data (phone/email/
  employer) in the tree. History was surface-scanned, not
  deep-scanned with a dedicated tool.

## Known gaps / not fixed (need decisions or bigger work)

- External reads can observe uncommitted speculative state
  while an ambient block transaction is open (batch 80).
  Read isolation is a design change, not a patch.
- Node RPC has no per-IP rate limiter (connection/body caps and
  semaphores only). Before any public RPC, put a per-IP limiter
  in the node or a reverse proxy in front of it.
- Gates 1–2 multi-machine proof, public testnet, external
  audit, independent validators: not done.
- Bridge is committee-attested, one-way; committee seeds on one
  relayer host. PQ (Dilithium2) is partial and off by default.
- Token display name "Zarax USD" in the registry seed data was
  left untouched: renaming seeded module state can change state
  hashes, so it needs a coordinated/Founder decision, unlike the
  cosmetic strings fixed above.
- Capacity above 800 tx/block is unmeasured; batch 85 measured
  sustained 800/block x 3 = 2,400/2,400 finalized (55.65 TPS).
  Do not quote TPS beyond measured figures.

## Founder decisions still open

Airdrop criteria/snapshot/amounts; multisig signer addresses +
thresholds and Founder payout address; genesis liquidity
reserve vs post-cliff pool; UBI verification provider;
delegation commission; bridge withdraw; GameFi reward rules;
fungible mint/burn authority; approved logo, domain, repo
rename, trademark; public testnet and external audit timing.

## Verification

- `cargo test --workspace --locked`: 874 passed / 0 failed / 15 ignored
- `cargo fmt --all -- --check`: clean after batch-83 formatting
- Clippy (`--workspace --all-targets`): 401 warnings, 0 errors.
  Mostly dead code in gated/experimental modules
  (private-contract, zkvm, privacy), loop-index and doc-list
  style. True unused imports fixed; the rest is deliberately
  not mass-edited in an audit batch (refactor risk) and the CI
  clippy step stays non-blocking until triaged. `cargo fmt`
  is clean and its CI step is now blocking.
- Frontend: explorer 20/20, web wallet 26/26, CLI wallet
  self-test passed; compose static verification OK.

## Batch 84 deeper sweep (25 Dec 2026)

Clippy at `875b52d`, deduplicated by file:line:code across
`--workspace --all-targets`: **385 unique warnings, 0 errors**
(raw stream 713 because example/bin targets re-include modules;
batch-83 note said 401 under its counting). Categories:
dead_code 181 (mostly gated private-contract/privacy/zkvm-v2
code — kept, not mass-deleted in an audit batch),
needless_range_loop 42, doc_lazy_continuation 25 +
doc_overindented 5, unnecessary_map_or 14, type_complexity 13,
manual_is_multiple_of 10, cloned_ref_to_slice_refs 9,
too_many_arguments 8, identity_op 7, manual_repeat_n 7,
manual_div_ceil 6, long tail ≤4 each. Machine-applicable safe
fixes applied for the small categories (385 → 314 unique warnings, recount verified; frontend explorer/wallet/wallet-app/web3-client tests pass; Rust 874/0/15); one clippy-fix that
removed public re-exports in `core/mod.rs` was caught by the
test build and reverted. Remaining warnings are style/dead-code
debt, not known correctness bugs; CI clippy stays non-blocking
until dead-code triage is done module by module.

Findings fixed: fabricated web-wallet vault price/peg/uptime;
stale "No EVM" add-network/web3-client claims; static explorer
chain-id/finality; community multisig env dropped by both
compose files (production boot impossible — HIGH); missing
consensus-bound env passthroughs; stale root
`testnet-config.toml`/`parallel_config.toml` (unread by code,
wrong chain/reward/CORS/faucet) and destructive
`scripts/optimize-tps-phase1.sh` archived; superseded
`docs/API|PARALLEL_EXECUTION|TPS_OPTIMIZATION|WHITEPAPER`
archived; token-standards EVM line; ZaraX branding leftovers.

Batch 85 closed the batch-84 proxy/container/key/validator-kit
items: Caddy is now an explicit public allowlist with default
deny and injects only the distinct public-scope
RPC_PUBLIC_API_KEY (operator endpoints require an internal key
at the node as well); node/validator containers run non-root
(uid 10001); compose services each get a distinct internal RPC
key; validator-kit writes no placeholder PQ/seed values and
--check-only validates key material, .env match, permissions and
seed hosts. GitHub About/topics/release metadata is prepared in
.github/repository-metadata.md, not yet applied. Still open:
live Caddy/Docker proxy smoke on a deployment host (no Caddy or
Docker binary in the dev VM; allowlist is unit-tested), gates
1–2 multi-machine, public testnet, external audit.
