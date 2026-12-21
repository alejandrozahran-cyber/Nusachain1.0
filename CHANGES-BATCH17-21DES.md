# Batch 17 — 21 Desember 2026

Roadmap 2.20 sisa terakhir non-keputusan: stablecoin rebalance
nyata (bukan bookkeeping). Arsitektur tidak berubah;
testnet/watchdog/tunnel tetap OFF; cap suplai native 19.000.000
NUSA tidak tersentuh (NUSD token terpisah, tidak ada jalur mint
native yang dilewati/dibuka).

## Inspeksi awal (`src/rpc/stablecoin.rs`, 2.211 baris)

Sudah nyata sebelum batch ini: NUSD adalah TokenRegistry ERC20
`0xTOKEN_NUSD` dengan suplai tetap = cap 100M dipegang reserve
`system:stablecoin:nusd_reserve`; mint = reserve→user, burn =
user→reserve, ekspansi rebalance = reserve→
`system:stablecoin:rebalance`, kontraksi = sebaliknya. Vault
collateral: native NUSA di escrow + token collateral (termasuk
USDC rasio terpisah 110%/threshold 105%) dinilai harga oracle
median segar; rebalance operator-only (`require_operator`),
cooldown 60 dtk, peg $1,00 ± $0,01, step 1%, CR dasar 150% /
maks 250% / step 5%. Policy (target ratio, pemicu, penerima
ekspansi) SUDAH terkode di konstanta/dokumen — tidak ada policy
baru yang diinvent.

Lubang yang ditemukan: ekspansi 1% per cooldown berjalan TANPA
cek backing — suplai bisa tumbuh sampai cap 100M walau collateral
tidak bertambah (mint tak berjaminan ke akun rebalance). Selain
itu: step dihitung f64 (`supply * 0.01`, tidak exact untuk u128
besar), ledger memakai saturating math, valuasi collateral hanya
dihitung di cabang implied-peg (feed collateral basi tidak
fail-closed di cabang feed NUSD langsung), dan tidak ada invariant
accounting yang diverifikasi sebelum leg token bergerak.

## Yang dikerjakan

- Batas backing ekspansi: suplai pasca-ekspansi harus tetap
  ter-backing di rasio dasar 150% oleh collateral bernilai oracle
  semua posisi aktif. `headroom = floor(collateral_usd / 1.50) −
  supply`; jumlah ekspansi = `min(supply/100, headroom, cap_room)`.
  Headroom nol → `Expansion blocked: no excess collateral`, suplai
  tidak berubah, CR tidak dilonggarkan — sekuat apa pun sinyal peg.
- Invariant accounting exact sebelum leg apa pun: token NUSD
  dipastikan ada, lalu `cap − saldo reserve` harus sama persis
  dengan ledger `nusd_supply`; drift (state diutak-atik / legacy
  tidak konsisten) → error fail-closed, tidak ada mutasi. Ini juga
  menjamin reserve benar-benar memegang jumlah yang akan di-mint.
- Valuasi collateral oracle dihitung di semua cabang rebalance:
  feed asset collateral yang hilang/basi sekarang fail-closed juga
  saat feed NUSD/USD langsung tersedia.
- Step exact integer `supply / 100` (floor) untuk ekspansi dan
  kontraksi; ledger checked_add/checked_sub yang divalidasi
  SEBELUM leg token bergerak (tidak ada leg selesai yang terdampar
  oleh error ledger).
- Kontraksi tidak berubah semantiknya: hanya membakar yang dipegang
  akun rebalance kembali ke reserve, saldo user tidak pernah
  disentuh; CR diperketat maks 250%.

## Tes

- Baru: `rebalance_expansion_requires_excess_collateral`
  (adversarial): operator kosong/bukan operator ditolak 403 tanpa
  mutasi; feed NUSD $1,05 dengan collateral tepat 150% → ekspansi
  diblokir 3x berturut-turut, suplai tetap; apresiasi collateral
  kecil (headroom < step 1%) → ekspansi tepat sebesar headroom,
  saldo token dan ledger bergerak sama persis, invariant
  `cap − reserve == ledger` terverifikasi, panggilan berikutnya
  diblokir lagi; ledger diutak-atik (+1 NUSD) → rebalance error
  accounting mismatch, tidak ada leg bergerak.
- Tes lama tetap hijau: `rebalance_fails_when_oracle_missing_or_stale`,
  `rebalance_uses_oracle_and_adjusts_peg_safely` (ekspansi ber-
  headroom, kontraksi, pengetatan CR).
- Full workspace: `cargo test --workspace` — 583 passed, 0 failed
  (167 lib + 380 bin + 17 + 10 + 2 + 7), 9 ignored.

## Sisa jujur

- Roadmap 2.20 tinggal mint/burn fungible umum: otoritas creator
  tidak persisten di model ERC20 — butuh keputusan Zahran, tidak
  dikerjakan.
- Ekspansi rebalance tetap masuk ke akun sistem rebalance (policy
  lama), bukan didistribusikan ke pasar/user; mekanisme distribusi
  (DEX/lending) adalah keputusan produk terpisah.
- Valuasi collateral memakai f64 harga oracle (seperti mint/burn
  yang sudah ada); headroom di-floor sehingga arah error konservatif
  (ekspansi lebih kecil, bukan lebih besar).
- State legacy yang ledger-nya drift dari saldo token akan menolak
  rebalance sampai direkonsiliasi operator — disengaja fail-closed.
