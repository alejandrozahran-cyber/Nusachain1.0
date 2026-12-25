# Batch 54 — DEX overflow + min_shares/min_amounts (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan.

- **`min_shares` pada add_liquidity** (serde-default 0 =
  perilaku lama): deposit ditolak sebelum debit bila shares
  yang akan di-mint di bawah minimum — perlindungan slippage
  terhadap rasio pool yang bergerak sejak quote, setara
  `min_amount_out` pada swap yang sudah ada.
- **`min_amount_a`/`min_amount_b` pada remove_liquidity**
  (default 0): burn ditolak bila salah satu leg kembali di
  bawah minimum; burn yang mengembalikan 0/0 juga ditolak.
- **Overflow transfer_shares:** akuntansi deposit proporsional
  memakai `deposited * take / shares` u128 polos (panic debug /
  wrap release pada posisi besar); sekarang mul_div 256-bit.
  Penjumlahan owned-shares di remove/transfer memakai
  checked_add, bukan `sum()` yang bisa panic.
- **Posisi LP merge:** deposit berulang ke pool sama kini
  merge ke satu entri posisi per (provider, pool), bukan push
  Vec tanpa batas. Merge di-pre-validasi sebelum debit agar
  tidak ada kegagalan setelah transfer.

Tes: dex module 9 passed termasuk
`batch54_min_shares_min_amounts_and_position_merge`
(min_shares menolak tanpa debit, deposit ganda merge jadi
1 posisi, min_amount menolak burn). Workspace penuh di
laporan batch.

Sisa jujur: request u128 tetap JSON number (di atas u64
butuh literal mentah seperti web wallet); posisi historis
dari snapshot lama dengan banyak entri per pool tetap
berfungsi (merge hanya untuk deposit baru).
