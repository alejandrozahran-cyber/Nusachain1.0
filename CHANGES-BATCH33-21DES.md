# Batch 33 — DEX canonical pair semua, deadline, transfer LP (21 Des 2026)

Audit batch 21 (sedang): DEX pair non-kanonik terpecah, LP
tidak bisa transfer, tanpa deadline/TWAP. Batch ini menutup
tiga yang pertama; TWAP oracle DEX belum (kebutuhan harga
eksternal — oracle quorum batch 25 sudah ada untuk itu).

## Perubahan

1. **Canonical pair untuk semua pair**: sebelumnya hanya
   NUSA-USDC/NUSD-USDC yang dikanonikkan; pair lain
   `B-A` vs `A-B` jadi dua pool terpecah. Sekarang semua
   pair diurutkan base-symbol (global pair mempertahankan
   urutan/pool_id lama), asset dinormalisasi
   (`0xTOKEN_USDC` -> `USDC`). Pool legacy terbalik dari
   snapshot restore tidak bisa dapat kembaran kanonik —
   create ditolak menunjuk pool_id lama.
   Konsekuensi test: pool WETH-USDC/WETH-DAI kini
   USDC-WETH/DAI-WETH, test diperbarui ke urutan kanonik.
2. **Deadline** opsional (`deadline` epoch detik) di
   swap/add/remove liquidity, dicek terhadap deterministic
   execution clock (identik di semua validator). Op yang
   mengantre melewati deadline gagal, bukan eksekusi di
   harga basi. Tanpa deadline = perilaku lama.
3. **Transfer LP shares**: `POST /dex/liquidity/transfer`
   (actor-bound `from` = signer, replicated path `dex/`),
   FIFO antar posisi, accounting deposit proporsional,
   penerima bisa remove liquidity. Locked
   MINIMUM_LIQUIDITY di burn address tidak bisa ditransfer;
   over-transfer/self-transfer ditolak.

## Batas jujur

LP shares tetap posisi registry internal, bukan token
ERC20 yang bisa diperdagangkan di pool lain. Deadline
opsional — client yang tidak mengisinya tetap tanpa
perlindungan stale-price selain `min_amount_out`.

## Test

Baru: reversed create collide, pair baru terkanonik
AAA-ZZZ, deadline kedaluwarsa ditolak saldo utuh,
over-transfer + burn transfer ditolak, transfer separuh
shares lalu recipient remove menerima payout nyata.

Workspace: **662 passed / 0 failed / 9 ignored**.
