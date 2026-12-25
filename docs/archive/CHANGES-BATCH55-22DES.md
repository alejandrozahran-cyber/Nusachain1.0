# Batch 55 — Marketplace cancel + duration bounds (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan.

- **Cancel listing** (`POST /marketplace/cancel-listing`,
  actor-bound ke `seller`): hanya seller, hanya listing
  aktif, ditolak bila NFT sedang di auction aktif. Sebelumnya
  listing tidak bisa dibatalkan sama sekali.
- **Cancel auction** (`POST /marketplace/auction/cancel`,
  actor-bound ke `seller`): hanya seller. Tanpa bid bisa
  kapan saja; dengan bid tertinggi hanya sebelum `end_time`
  dan bid escrow di-refund penuh ke bidder sebelum auction
  dinonaktifkan (gagal refund = auction tidak berubah).
  Setelah `end_time` dengan bid, cancel ditolak — pemenang
  berhak settlement via `end_auction`.
- **Duration bounds:** auction 60 detik – 30 hari
  (`MIN/MAX_AUCTION_DURATION_SECS`); sebelumnya durasi
  raksasa mengunci NFT + escrow selamanya
  (`saturating_add`). `end_time` kini `checked_add`.
- Harga listing 0 dan starting bid 0 ditolak.

Tes: marketplace + auth module termasuk
`batch55_cancel_listing_auction_and_duration_bounds`
(durasi 0/59/>30hari/u128::MAX ditolak, stranger tidak bisa
cancel, cancel auction me-refund escrow penuh, double-cancel
ditolak, NFT bisa di-list ulang). Workspace penuh di laporan
batch.

Sisa jujur: anti-sniping extension dan reserve price tidak
dibangun (keputusan produk Founder); cancel setelah end
tanpa bid tetap diizinkan (setara end_auction no-bid).
