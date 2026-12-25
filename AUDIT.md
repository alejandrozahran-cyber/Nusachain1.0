# ZaraX — internal audit (batch 83)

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
- Capacity above 600 tx/block and sustained multi-block load
  are unmeasured; do not quote TPS beyond batch-80 figures.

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
