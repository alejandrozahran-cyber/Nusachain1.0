# Batch 59 — Restore invariants DEX + marketplace (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan. Snapshot korup/rusak kini ditolak sebelum state
live disentuh, bukan diterima lalu meledak saat settlement.

- **DEX restore:** posisi tidak boleh menunjuk pool yang
  tidak ada; total shares semua posisi per pool tidak boleh
  melebihi `total_shares` pool (shares fantom akan menguras
  escrow saat remove); pair token tidak boleh sama/kosong;
  fee tidak boleh di atas 100% (10.000 bps).
- **Marketplace restore:** royalty semua NFT dalam batas;
  listing/auction aktif harus menunjuk NFT yang ada dan
  dimiliki seller; listing aktif tidak boleh bersamaan
  dengan auction aktif untuk NFT sama; harga listing aktif
  > 0 dan currency NUSA; state bid auction koheren
  (current >= starting, bidder bukan seller, tanpa bidder
  berarti current == starting).
- **Mint counter repair:** counter hasil restore tidak
  pernah di bawah suffix ID token terbesar + 1, jadi mint
  berikutnya tidak pernah collide dengan NFT hasil restore.

Tes: `batch59_restore_rejects_phantom_shares` (DEX) dan
`batch59_restore_invariants_and_counter_repair`
(marketplace), keduanya membuktikan state live tidak
berubah saat restore ditolak. Workspace penuh di laporan
batch.

Sisa jujur: invariant escrow-vs-ledger (saldo escrow
cukup untuk kewajiban) tidak dicek di restore karena saldo
hidup di WorldState terpisah; modul lain (bridge,
stablecoin, token) belum diaudit sedalam ini.
