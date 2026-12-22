# Batch 58 — Explorer history pagination + deep scan (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan.

- **Pagination** `GET /explorer/address/{addr}/history
  ?limit=&offset=`: limit 1–200 (default 200), offset
  0–10.000 (default 0); nilai invalid = 400, tidak pernah
  di-clamp diam-diam. Response menambah `limit`, `offset`,
  `truncated` (aditif, field lama utuh).
- **Scan KV newest-first:** sebelumnya backend embedded-KV
  hanya memindai payload height 0..1000, jadi module op di
  atas height 1000 hilang diam-diam dari history. Sekarang
  scan mundur dari tip per window 1000 height, berhenti
  saat halaman terpenuhi, dibatasi 100 window (100 ribu
  block) — menyentuh batas menyalakan `truncated: true`,
  bukan history parsial yang terlihat lengkap.
- Jalur Postgres memakai LIMIT terikat yang sama
  (offset+limit+1 untuk deteksi truncated).

Tes: `batch58_explorer_history_pagination_and_deep_scan`
(op di height 1500–1502 ditemukan, halaman 2+1 benar,
truncated akurat, limit/offset invalid 400) +
`batch41_absent_semantics_preserved` tetap hijau.
Workspace penuh di laporan batch.

Sisa jujur: offset dalam pada jalur Postgres tetap
O(offset); cursor-based pagination belum dibangun.
Scan KV tanpa op untuk alamat kosong memindai sampai
100 window sebelum menyatakan truncated.
