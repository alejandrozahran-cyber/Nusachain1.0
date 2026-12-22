# Batch 60 — Root Postgres dirty-tracking SQL, scan O(state) dihapus (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan. Skema leaf, genesis binding, dan config hash
tidak berubah: batch ini mengubah cara root yang sama
dihitung, bukan yang di-commit root itu. TPS finalized
terukur ~149 tidak berubah (tidak diukur ulang; ini
bukan benchmark).

Sisa batch 41/42/47 ditutup: root Postgres sebelumnya
scan semua account/module/proposal/vote tiap panggilan
(O(state) baris + kanonikalisasi; hanya langkah tree yang
incremental). KV/memory sudah incremental sejak batch
38; sekarang Postgres menyusul.

- **Dirty-tracking di database, bukan di satu jalur
  kode:** trigger SQL di semua tabel yang memberi makan
  leaf Merkle (`accounts`, `module_state`,
  `governance_proposals`, `governance_votes`,
  `validator_stakes`, `validator_unbonding`,
  `slashed_evidence`) mencatat dirty-key ke tabel
  `merkle_dirty` dalam transaksi yang sama dengan
  tulisannya. Semua jalur tulis tertangkap (method
  WorldState, raw SQL governance, SQL operator manual,
  COPY); rollback transaksi/ambient/savepoint ikut
  me-rollback dirty-nya, jadi tidak ada dirty basi.
  Rename primary key mencatat key lama (delete leaf) +
  key baru. TRUNCATE (tidak memicu row trigger)
  mencatat sentinel full-rebuild lewat statement
  trigger.
- **Root incremental:** hanya entry kotor yang
  di-derive ulang (query point/ANY lewat konstruktor
  kanonik yang sama persis dengan full scan; leaf
  `validators` di-derive dari tiga tabel kecilnya,
  O(validators) bukan O(state)), lalu di-fold ke tree
  sebelumnya dengan `apply_updates`. Jalur proof
  (`state_merkle_proof`, `..._with_value`,
  `..._for_root`) memakai tree yang sama, tidak scan
  lagi kecuali state oversized (values dropped).
- **Race-safe tanpa mengunci writer:** tiap upsert
  dirty menaikkan `revision` monoton; konsumen root
  hanya menghapus baris dirty yang revision-nya tidak
  berubah sejak dibaca. Writer yang commit di tengah
  root menaikkan revision, delete jadi no-op, root
  berikutnya me-derive ulang key itu (idempotent) —
  perubahan ter-commit tidak bisa hilang di antara
  baca dirty dan delete. Root di-serialisasi per proses
  (`pg_merkle_lock`) agar dua root konkuren tidak
  mengonsumsi dirty set yang sama.
- **Fail-closed:** tidak ada base tree (boot), tracking
  belum terpercaya, owner mismatch (proses lain
  mengklaim DB yang sama dan mungkin sudah mengonsumsi
  dirty yang belum pernah dilihat proses ini), sentinel
  TRUNCATE, atau dirty-key korup/asing apa pun memaksa
  full-scan eksplisit. Capture dirty diambil SEBELUM
  scan dan dihapus kondisional sesudahnya, jadi tulisan
  yang balapan dengan scan entah masuk scan atau
  bertahan sebagai dirty — tidak pernah dua-duanya
  hilang. Skema dirty yang hilang/rusak dicoba
  diperbaiki sekali (DDL aditif + klaim owner, di luar
  ambient tx); kalau perbaikan gagal root tetap benar
  via full scan dan tracking tetap tidak terpercaya
  sampai perbaikan berhasil. Ragu = bayar scan, tidak
  pernah root salah diam-diam.
- **Migrasi aditif:** `CREATE TABLE/SEQUENCE IF NOT
  EXISTS`, `CREATE OR REPLACE FUNCTION`, trigger
  drop-if-exists + create; aman di DB pra-batch-60.
  Root pertama setelah upgrade selalu full scan (belum
  ada base tree di memori), jadi riwayat pra-trigger
  tidak pernah dipercaya secara incremental.

Tes: `batch60_dirty_key_parse_validation` (key korup
ditolak parse), `batch60_dirty_ddl_covers_every_leaf_table`
(row+TRUNCATE trigger di 7 tabel, revision bump, rename
key lama — regresi cakupan trigger ketahuan),
`batch60_dirty_incremental_root_matches_full_build`
(simulasi state+dirty: 60 ronde mutasi campuran —
ubah/hapus/rename account, module termasuk local-only,
proposal, vote dengan voter ber-slash, validators —
root incremental byte-identik full build tiap ronde).
`pg_merkle_dirty_tracking_root_equivalence` ignored
mengikuti pola tes PG existing (env
`NUSA_TEST_DATABASE_URL`): root incremental == full
scan setelah tulis API + raw SQL + delete, dirty
terkonsumsi, rollback ambient memulihkan dirty+root,
baris dirty korup dan TRUNCATE jatuh ke full scan yang
benar, owner steal memaksa full scan. Workspace penuh
di laporan batch.

Sisa jujur: Postgres live TIDAK tersedia di VM ini
(tidak ada binary postgres/psql/docker), jadi tes PG
di atas belum terverifikasi live — yang terverifikasi
in-process adalah logika parse/DDL-coverage/ekuivalensi
dirty→root; sintaks SQL trigger/unnest/ANY baru terbukti
saat tes ignored itu dijalankan terhadap scratch
Postgres. Asumsi satu proses pemilik DB Postgres
(arsitektur existing: ambient tx + cache per proses)
tetap berlaku; owner-check menangkap proses kedua yang
boot, tapi dua proses yang sama-sama aktif menulis +
menghitung root dalam jendela yang sama persis masih
bisa saling mendahului — mitigasi penuhnya advisory
lock lintas proses, belum dibangun. State oversized
(values dropped) tetap full scan tiap root, sama seperti
sebelumnya. Leaf `validators` tetap O(validators) per
perubahan validator, bukan O(dirty) murni.
