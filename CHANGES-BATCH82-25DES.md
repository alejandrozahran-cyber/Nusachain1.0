# Batch 82 — professional wallet + explorer home + airdrop campaign (25 Dec 2026)

Founder permission (25 Dec 2026 12:14 WIB): "Aku paham isi repo
bisa menjalankan kode saat diproses, lanjutkan batch 80 sampai 83
di clone itu: build, test, edit, ukur TPS, secret-scan, push tiap
batch." Head before: `b77d531` (batch 81). Founder direction:
wallet + explorer + airdrop campaign very professional and
user-friendly, explorer with a home like Solana/big-chain
explorers. Tokenomics unchanged: cap 19,000,000 = dev 2M +
Founder 1M + community airdrop 2M + public emission 14M, reward
5, halving 1,400,000 blocks, 12s block time, BFT-only.
VPS/testnet/watchdog/tunnel, zahran-2-chain, QRIS/payments,
dynamic anti-spam fee: untouched. Nothing deployed publicly.
Backend (Rust/Go) untouched — frontend only.

## Branding (all three frontends)

- ZaraX with capital X everywhere user-facing (chain names
  "ZaraX Mainnet/Testnet" included); internal identifiers,
  storage keys, `nusa1…` addresses and network ids unchanged for
  compatibility.
- Palette: Rose Pink `#F4A6C1`/`#D98BA8` × Champagne Gold
  `#D6B77A` on deep plum `#241923`, luxury/elegant. Hot-pink
  `#FF2E93` cyber theme removed.
- The rejected token-logo SVGs are deleted
  (`explorer-frontend/assets/`, `web-wallet/assets/`) and replaced
  by a clean text wordmark (gold serif "X" mark + Zara**X**) and
  text coin badges (Z / Z$ / W). Favicon is a tiny inline data-URI
  "X", not a logo file.
- Explorer no longer loads Google Fonts (external CDN): local
  font stacks only, CSP tightened (`style-src 'self'`,
  `font-src 'self'`). Docker explorer image no longer copies the
  deleted assets dir.

## Explorer (ZaraX Scan)

- Home keeps the big-explorer shape — hero universal search,
  live KPI cards (height, window TPS measured from the blocks
  actually returned, circulating/cap, UBI pool + validators),
  activity chart, latest blocks + latest transactions — now in
  the ZaraX palette with a Community Airdrop strip (2M ZRAX,
  live locked/released from `/supply`, honest `—` when the API is
  unreachable).
- Stale constants fixed to node truth: halving interval
  1,600,000 → **1,400,000**, last emission height 88,200,000,
  public emission 16M → **14M**, community airdrop 2M added;
  allocation list (2+1+2+14=19M) rendered in Tokenomics with a
  test asserting the sum. Founder and community vesting cards
  join the dev-fund card (live `founder_*` /
  `community_airdrop_*` supply fields).
- Search is stricter and clearer: `0x`+64 hex = tx, `0x`+40 hex =
  EVM address/contract, ambiguous `0x` lengths rejected instead
  of guessed. Network badge no longer claims "Mainnet Live" just
  because an API answered — it says "Terhubung ke node".
- Deep links: `#/block/<h>`, `#/tx/<hash>`, `#/address/<addr>`,
  `#/tab/<tab>` (shareable, back-button friendly; unknown routes
  ignored). Detail drawers for block/tx/address/validator/
  supply/airdrop keep honest empty/error states and never invent
  a proposer.

## Airdrop campaign (explorer tab + wallet tab)

- New Airdrop page: 2,000,000 ZRAX allocation, genesis split,
  vesting cliff 6 months + 24 monthly releases, multisig release
  from `system:community-airdrop`, live bucket status from the
  node `/supply` payload (balance/vested/released/unlocked/
  locked/genesis; unknowns stay "— tidak diketahui").
- Eligibility is honestly **not yet determinable**: no backend
  exists and the Founder has not decided criteria, snapshot, or
  per-person amounts. The address checker validates format and
  reports only on-chain facts it actually read (balance, indexer
  activity) with an explicit "bukan janji alokasi". No claim
  button is enabled, no amount is promised, and both pages warn
  that ZaraX never asks for seed phrase/private key/fees.
- Campaign steps are documented as the future official flow
  (announce criteria → eligibility check → staged claim
  following vesting → on-chain audit in the explorer).

## Web wallet

- **Receive**: address + QR code generated fully locally by the
  new zero-dependency `web-wallet/qr.js` (byte mode, EC level M,
  versions 1–6; a 43-char `nusa1…` address is version 4). The
  address never leaves the device to be rendered; oversize
  payloads throw instead of truncating. Verified by an
  independent Python decoder (format bits, unmask, deinterleave,
  Reed–Solomon syndromes zero, payload round-trip) plus unit
  tests. Receive works while locked (address is public) and is
  labelled as such.
- **History**: device-local activity log (send/eth-send/swap
  broadcast from this browser, capped at 50, clearable, labelled
  as device-only) plus on-chain history from a user-configured
  explorer indexer API (new optional setting; empty by default —
  no invented public endpoint, honest empty/error states).
- **Balances**: WZRAX card added (`0xTOKEN_WZRAX`, 12 dec)
  alongside ZRAX/ZRAXD/USDC, same unknown-never-zero handling.
- **Send UX**: pre-signing validation with friendly errors
  (address format, positive amount, fee, insufficient known
  balance), busy state on the submit button. Existing flows
  (add-network EIP-3085, injected-wallet send, swap with quote
  guard, stake/delegation, vault) unchanged in behaviour; UBI
  claim stays honestly disabled until real human verification
  exists.
- Airdrop tab mirrors the campaign status with the user's own
  address/facts and a disabled "Klaim (belum dibuka)" button.

## Tests / verification

- `explorer-frontend`: 16/16 (updated halving/search/branding
  expectations + new allocation-sum, deep-link, airdrop-status
  and eligibility-honesty tests).
- `web-wallet`: 25/25 (updated branding/asset expectations + new
  QR structure/capacity, send-validation, activity-log and
  airdrop-honesty tests).
- `wallet-app`: self-test passed (add-network page rebranded).
- Visual QA with headless Chromium against a local mock API
  (QA only, not committed): explorer home, airdrop tab, wallet,
  receive-QR + on-chain history, mobile 390px. Mobile nav tabs
  scroll horizontally with smaller padding.
- Backend untouched, so no cargo run this batch; the 874-test
  Rust suite state is unchanged from batch 81.

## Remaining gaps (batch 83 / Founder decisions)

- Airdrop eligibility backend + criteria/snapshot/per-person
  amounts: Founder decision, then build.
- Approved ZaraX logo/branding asset (wordmark is a placeholder
  by design), domain, multisig signer addresses/thresholds,
  genesis liquidity reserve vs post-cliff pool, UBI provider,
  public testnet, external audit — unchanged open items.
- Batch 83: total internal audit + MD docs tidy + missing
  features/bug fixes/code quality for the public repo.
