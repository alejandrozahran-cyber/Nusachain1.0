# Batch 63 — Retensi histori rollup aman, default tercatat (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan ekonomi Founder tidak
diputuskan: ini kebijakan operasional aman dengan default
eksplisit yang bisa diubah Founder.

## Inventaris histori rollup (sebelum batch ini)

Di `src/rpc/rollups.rs` (snapshot modul tereplikasi, masuk state
hash) per rollup tumbuh tanpa batas:

- `transactions`: semua tx selamanya, termasuk `data` (cap
  256 KiB/tx, batch 52) dan `execution_output`.
- `batches`: per batch `pre_batch_state` = snapshot L2 PENUH
  (balances + storage) — ini pembengkak terbesar — plus `proof`
  (fraud cap 64 KiB; validity proof belum ada cap ukuran).
- `deposit_log`/`withdraw_log`: sudah di-prune batch 52 saat
  tidak ada batch unfinalized yang bisa me-replay-nya.
- `deposits` + `l2_states` (balances/storage live): state hidup,
  bukan histori — tidak pernah diprune. Catatan jujur: storage
  live juga tumbuh per tx (`tx:{hash}:output|data` di
  `execute_batch_transactions`, masuk `compute_state_root` di
  `l2-vm`); memprune itu mengubah semantik root, jadi TIDAK
  disentuh batch ini (sisa jujur di bawah).
- ID batch diturunkan dari `batches.len() + 1`: memprune batch
  apa pun tanpa counter persisten akan memakai ulang ID.
- Konsumen histori: fraud-proof re-execution (tx +
  `pre_batch_state` batch unfinalized), sequential finalize,
  withdraw (flag finalized/pending), replay deposit/withdraw
  saat cascade-revert, watchdog auditor L3 (`GET /rollups`,
  chaining `prev_state_root` dari batch retained pertama),
  query `GET /rollups/{id}/batch/{n}`.

## Desain retensi

Default tercatat: **OFF — simpan selamanya**
(`ROLLUP_HISTORY_RETENTION_SECS=0`,
`ROLLUP_HISTORY_MAX_RETAINED_BATCHES=0`), meniru pola
`MODULE_RECEIPT_RETENTION_BLOCKS`. Alasan: histori rollup adalah
data-availability/audit; membuangnya adalah keputusan
operator/Founder, bukan default diam-diam. Trade-off jujur:
dengan default ini histori tetap tumbuh tanpa batas sampai
Founder/operator mengaktifkan retensi — mekanisme + cap di bawah
tersedia dan teruji, tinggal dinyalakan seragam.

Saat diaktifkan, yang boleh diprune SANGAT sempit
(`prune_history`, hanya di dalam op lifecycle batch tereplikasi
create/finalize/validity/fraud dengan jam deterministik blok;
tidak pernah di read/restore):

- hanya prefix kontigu batch **finalized atau reverted**
  (finalized sudah ireversibel di kode: fraud proof menolaknya,
  cascade tidak bisa melewatinya; reverted tx-nya sudah kembali
  pending), berhenti di batch pertama yang tidak eligible;
- hanya yang **lewat challenge window + retensi**: clock mulai
  di `challenge_period_end` (pembuatan + 7 hari), retensi
  positif di-clamp naik ke lantai 7 hari, jadi prune tercepat
  = pembuatan + 14 hari; konfigurasi apa pun tidak bisa masuk
  ke challenge window. Nilai invalid/negatif/kosong fail-closed
  ke OFF (tidak memprune karena typo), nilai raksasa di-clamp
  turun;
- cap jumlah (`..._MAX_RETAINED_BATCHES`) memprune kelebihan
  yang sudah lewat lantai umur yang sama; cap tidak pernah
  mengalahkan finality/umur, dan kelebihan cap tidak pernah
  menolak batch baru (menolak create_batch akan mengunci exit)
  — histori muda yang melebihi cap ditoleransi tumbuh sementara;
- tidak pernah: batch unfinalized/challengeable, tx
  pending/reverted-pending (`batch_id=0`), replay log, state
  live, `state_root`, dan dua anchor — batch terbaru dan batch
  finalized terbaru — supaya linkage root tetap bisa diaudit
  dari batch finalized retained (auditor L3 tetap benar);
- determinisme konsensus: kedua env terikat `config_hash`
  (pola batch 48, resolver yang sama persis dengan konsumennya)
  karena snapshot rollup masuk state hash — validator yang
  memprune berbeda gagal handshake, bukan divergen state.
  Mengubahnya = perubahan terkoordinasi semua validator.
  Pass-through compose root + validator-kit ditambahkan
  (verifier statis batch 62 tetap OK), terdokumentasi di
  `.env.example`.

Bookkeeping persisten baru di `Rollup` (serde-default, snapshot
lama tetap terbaca): `next_batch_id` (ID tidak pernah dipakai
ulang setelah prune; legacy diturunkan saat restore) dan
`pruned_through_batch_id` (watermark prefix terprune).
`deposit/withdraw_log.after_batch_id` sekarang dari counter ini,
bukan `batches.last()`. Query batch terprune menjawab
`410: Batch N pruned by history retention ...`, dibedakan dari
`Batch not found` (envelope REST tidak berubah, pola string
`403:` yang sudah ada); fraud/finalize/validity pada ID terprune
menjawab sama. Stats: `total_batches` = lifetime
(retained+pruned, identik dengan lama saat retensi off) plus
`retained_batches`/`pruned_batches` eksplisit.

Restore memvalidasi sebelum menyentuh state hidup: batch
retained harus di atas watermark dan urut, tidak ada batch
finalized+reverted, `next_batch_id` tidak boleh memakai ulang
ID, tx tidak boleh menunjuk batch terprune/nonexistent —
snapshot inkonsisten ditolak eksplisit, bukan diam-diam
membangkitkan histori/tx. Restore tidak pernah memprune.

## Tes

Baru di `src/rpc/rollups.rs` (+ 2 env di tes config_hash p2p):

- `batch63_retention_resolvers_default_off_clamp_and_fail_closed`
  (unset/invalid/negatif/0 = off; clamp lantai 7 hari + ceiling).
- `batch63_prune_only_aged_irreversible_prefix_keeps_anchors_and_pending`
  (prefix berhenti di unfinalized, batch muda utuh, anchor +
  pending/reverted-pending utuh, root tidak bergerak, off = nol).
- `batch63_count_cap_prunes_aged_excess_never_young_or_challengeable`.
- `batch63_prune_then_fraud_revert_withdraw_and_id_continuity`
  (prune b1 saat b2 finalize; 410 vs not-found; snapshot/restore
  pasca-prune; fraud-revert b3 eksak, withdraw lama tidak
  bangkit, encumbrance re-pended utuh, ID lanjut 4).
- `batch63_restore_rejects_inconsistent_pruned_history_and_derives_legacy`.

`cargo test --workspace --locked`: **770 passed / 0 failed / 15 ignored** (765 batch 62 + 5 baru).
`python3 scripts/verify_compose_static.py`: OK (5 warning lama
yang sama dengan batch 62).

## Sisa jujur / keputusan Founder yang masih terbuka

- Nilai retensi/cap produksi belum diputuskan (default off =
  simpan selamanya). Menyalakannya butuh nilai sama di semua
  validator (config_hash) — keputusan Founder/operator.
- Prune oportunistik di op lifecycle batch: rollup idle tidak
  terprune sampai ada create/finalize berikutnya.
- Storage live L2 (`tx:{hash}:output|data`) tetap tumbuh per tx
  dan masuk state root; memprunenya butuh desain root tersendiri.
- Validity proof belum ada cap ukuran saat submit (fraud proof
  sudah 64 KiB); histori proof ikut terprune bersama batch-nya.
- Cap bytes tidak diimplementasikan: cap jumlah + umur +
  cap per-batch (1.000 tx, data 256 KiB) yang tersedia; worst
  case per batch tetap besar bila data tx dimaksimalkan.
- Node yang sudah memprune tidak bisa melayani histori lama ke
  auditor/arsip eksternal; arsip sebelum prune adalah urusan
  operator. Downgrade ke binary lama setelah prune tidak aman
  (binary lama menurunkan ID dari panjang retained) — upgrade
  terkoordinasi, seperti perubahan skema snapshot sebelumnya.
- State unchanged: testnet publik OFF, belum audit eksternal,
  gate 1–2 in-process saja, TPS finalized terukur ~149.
