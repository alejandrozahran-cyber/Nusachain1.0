# Batch 57 — Lending accrual time-based (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, block time Founder tidak
diputuskan — justru batch ini melepas ketergantungan padanya.

- **Accrual berbasis waktu chain, bukan jumlah block:**
  sebelumnya faktor bunga memakai `delta_blocks /
  BLOCKS_PER_YEAR` dengan asumsi hard-code block time 0,5
  detik, jadi APY efektif diam-diam bergantung pada
  parameter yang belum diputuskan Founder. Sekarang
  `delta_secs / SECONDS_PER_YEAR` (31.536.000).
- **Jam accrual deterministik:** timestamp block yang
  di-pin saat eksekusi tereplikasi
  (`deterministic_execution_time`), selain itu timestamp
  block terakhir, selain itu 0. Tidak pernah wall clock,
  jadi eksekusi lokal dan replay meng-accrue identik untuk
  state chain yang sama.
- **Migrasi snapshot:** pool menyimpan `last_accrual_time`
  (snapshot lama tanpa field ini = -1); accrual pertama
  menginisialisasi jam tanpa menagih bunga untuk interval
  yang tidak diketahui. Jam tidak maju = tidak ada bunga
  negatif. `last_accrual_block` tetap sebagai bookkeeping.

Tes: lending module termasuk
`batch57_accrual_is_time_based_not_block_based` (1 tahun
chain time pada APY 12% = utang +12% sama persis untuk
1 block maupun 10 juta block; snapshot lama tidak ditagih;
jam mundur tidak mengurangi utang). Tes accrual/liquidation
lama yang memajukan block bertimestamp +1 detik tetap
hijau. Workspace penuh di laporan batch.

Sisa jujur: granularitas 1 detik (timestamp block);
interval sebelum migrasi batch ini tidak di-accrue
(sengaja, agar tidak menagih bunga fiktif).
