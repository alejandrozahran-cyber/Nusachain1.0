# Batch 52 — Rollup: empty batch ditolak, cap pending/data, withdraw_log replay (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan.

- **Empty batch ditolak.** `create_batch` tanpa transaksi
  pending sebelumnya tetap membuat batch (state root maju,
  challenge/finality bookkeeping jalan, exit terblokir batch
  unfinalized) — hanya berguna untuk griefing exit dan bloat
  snapshot. Sekarang error `Cannot create empty batch`.
  Tes gate3 boundary diperbarui mengikuti perilaku baru.
- **Cap pending/data/address.** `submit_transaction` sebelumnya
  tanpa batas jumlah pending dan ukuran `data` (WASM di-dry-run
  saat submit). Sekarang: maks 10.000 pending per rollup
  (`MAX_PENDING_TXS`), data maks 256 KiB (`MAX_TX_DATA_BYTES`),
  alamat from/to maks 256 char dan alamat `system:` ditolak
  sebagai pihak L2 (konsisten dengan deposit/withdraw).
  Kelebihan ditolak eksplisit, tidak di-drop diam-diam.
- **Withdraw_log + replay fraud-revert.** Deposit yang terjadi
  setelah batch yang di-revert sudah di-replay (kredit) saat
  cascade-revert, tetapi withdrawal tidak dicatat sama sekali:
  dana yang sudah dibayar keluar di L1 bisa bangkit lagi di
  state L2 hasil restore dan di-withdraw dua kali. Sekarang
  setiap `bridge_withdraw` mencatat `withdraw_log`
  (address/amount/after_batch_id, serde-default untuk snapshot
  lama) dan fraud-revert me-replay-nya sebagai debit simetris
  setelah replay deposit.
- **Prune replay logs.** Entri deposit/withdraw dengan
  `after_batch_id` di bawah batch unfinalized non-reverted
  terkecil tidak akan pernah ter-replay lagi; di-prune saat
  create_batch dan fraud-revert agar log tidak tumbuh tanpa
  batas di memori/snapshot.

Tes: rollups module hijau termasuk tes baru
`batch52_pending_data_caps_and_withdraw_log_replay`
(data cap, system address, pending cap 10.000, withdraw
tercatat, replay debit 1.000→800 bukan bangkit 1.000).
Workspace penuh: lihat laporan batch (749 passed / 0 failed / 13 ignored).

Sisa jujur: prune tidak jalan di finalize (borrow batch),
tetapi jalan di create_batch berikutnya; transaksi historis
`transactions`/`batches` tetap tumbuh tanpa batas per rollup
(pruning historis butuh keputusan retensi Founder/operator).
