# Batch 83 — total internal audit + docs tidy + quality (25 Dec 2026)

Founder permission (25 Dec 2026 12:14 WIB): "Aku paham isi repo
bisa menjalankan kode saat diproses, lanjutkan batch 80 sampai 83
di clone itu: build, test, edit, ukur TPS, secret-scan, push tiap
batch." Head before: `868b099` (batch 82). Tokenomics unchanged:
cap 19,000,000 = dev 2M + Founder 1M + community airdrop 2M +
public emission 14M, reward 5, halving 1,400,000 blocks, 12s
block time, BFT-only. VPS/testnet/watchdog/tunnel,
zahran-2-chain, QRIS/payments, dynamic anti-spam fee: untouched.
KZG/BLS remain fail-closed. Nothing deployed.

## Audit

Full write-up in `AUDIT.md` (repo root). Headlines: supply
invariant, BFT quorum/locking, escrow-vs-ledger restore checks,
EVM wiring, module rows, API auth/rate limits and airdrop
honesty verified sound; secrets/personal-data surface scan
clean. Fixed: stale public claims (Zarax→ZaraX, ~149/~50,000 TPS
retired for batch-80 finalized figures, tokenomics table now
sums to 19M, EVM wired, multisig implemented-but-unconfigured,
validator-kit halving/production wording, broken CONTRIBUTING
link). Not fixed, recorded: speculative-state read visibility,
no per-IP rate limit on node RPC, "Zarax USD" seeded token name
(state-hash risk, Founder/coordinated decision), 401 clippy
warnings (dead-code/style; true unused imports fixed).

## Docs consolidation

Root Markdown 115 → 8 (`README`, `TOKENOMICS`, `ROADMAP`,
`AUDIT`, `SECURITY`, `CHANGELOG`, `CONTRIBUTING`,
`CODE_OF_CONDUCT`). All `CHANGES-*` records and older reports
moved to `docs/archive/` via `git mv` (nothing deleted, history
intact) with a do-not-quote archive index. README rewritten
concise and honest; CHANGELOG condensed with batches 73–83;
new `ROADMAP.md` (gates, gaps, Founder decisions) and `AUDIT.md`.
`scripts/verify_compose_static.py` updated for the archived
`DOCKER_QUICKSTART.md` path; kept-doc links checked mechanically
(no broken links).

## Explorer / wallet features (backend already existed)

- Explorer: WZRAX balance tile on the address page, drawer Share
  deep-link button (http/https origins only), show-more
  pagination for address history and the transactions table
  (was silent truncation at 80/60), validator address/status
  filter with honest empty state.
- Web wallet: on-chain history show-more pagination (was silent
  truncation at 30), copy-hash buttons on local + on-chain
  history rows.
- Airdrop eligibility backend deliberately NOT built: criteria
  are a Founder decision; pages remain honest.

## Code quality

- `cargo fmt --all` applied (75 files had drifted, formatting
  only); CI fmt step promoted to blocking.
- Unused imports removed; user-facing ZaraX strings
  (`web3_clientVersion`, RPC banner, tps_bench banner now says
  in-memory/not chain TPS).
- Clippy `--workspace --all-targets`: 401 warnings / 0 errors,
  left non-blocking in CI until triaged (no mass refactor in an
  audit batch).

## Tests

- Rust: `cargo test --workspace --locked` 874 passed / 0 failed / 15 ignored.
- Explorer frontend 20/20 (16 + 4 new), web wallet 26/26
  (25 + 1 new), CLI wallet self-test passed, bridge relayer
  7/7, compose static verification OK (4 known warnings).
- Go explorer tests and Python L3 tests not run: no Go toolchain
  and missing Python crypto deps in this environment (not code
  failures); CI covers both.

## Remaining Founder decisions

Airdrop criteria/snapshot/amounts; multisig signers/thresholds
+ Founder address; genesis liquidity reserve vs post-cliff
pool; UBI provider; delegation commission; bridge withdraw;
GameFi rewards; fungible mint/burn authority; approved logo,
domain, repo rename, trademark; public testnet; external audit.
