# De-quarantine batch 2 — executor variants + benchmarks (20 Dec 2026)

Arahan Zahran: semua terimplementasi dan terintegrasi, tidak ada kode
tidak terpakai; karantina adalah antrean fix-and-restore. Batch ini
menghidupkan lagi executor variants dan benchmark dari `archive/`
dengan implementasi nyata. Sisa antrean archive: `kms/` (tulis ulang
aman), 16 package Go orphan `l1-core-pkg/`, `scripts/` regenerasi.

## Yang hidup lagi

- **`state_batched`** — `batch_load` membaca saldo/sequence nyata dari
  `WorldState` (akun tidak ada = absen, bukan saldo karangan
  1.000.000), `apply_tx` meniru semantik `apply_nusa_tx` persis
  (sender harus ada, sequence cocok, saldo menutup amount+fee, debit
  amount+fee, sequence+1, kredit amount, self-transfer net -fee),
  `batch_commit` mempersist akun termodifikasi via
  `set_balance`/`set_sequence`.
- **`executor_batched`** — load sekali, eksekusi in-memory urutan
  deterministik, commit sekali. Receipt dari hasil eksekusi nyata.
- **`executor_fast`** — apply nyata per chunk, receipt hasil apply;
  `execute_blockstm_fast` delegasi Block-STM nyata; mode lama
  "memory only" menjadi `execute_dry_run` eksplisit: simulasi di
  salinan batched, tidak commit apa pun.
- **`executor_mega`** — batched load/execute/commit + `UltraCache`
  dihangatkan dari state nyata dan di-refresh setelah commit.
- **`executor_extreme`** — verifikasi tanda tangan paralel CPU,
  signature invalid ditolak tanpa sentuh state, tx valid di-apply
  lewat jalur `apply_nusa_tx` yang sama dalam urutan blok, cache
  in-memory di-refresh dari state ter-commit.
- **`redis_state`** — nama jujur `InMemoryAccountCache`: cache
  proses-lokal dengan write buffer, bukan Redis, bukan state store.
  Dipakai `ExtremeExecutor`.
- **`gpu_verify`** — nama jujur `ParallelSignatureVerifier`: verifikasi
  Ed25519 paralel CPU (rayon), ter-wire ke `ExtremeExecutor` dan
  `TransactionExecutor::verify_signatures_parallel`. Tidak ada jalur
  GPU.
- **`benchmark` + examples** — hanya pengukuran nyata berlabel
  in-memory: sequential vs batched executor pada tx bertanda tangan
  identik (`benchmark_comparison`), micro-benchmark verifikasi
  Ed25519 sequential vs paralel (`benchmark_theoretical`, bukan lagi
  simulasi TPS teoretis), demo ekuivalensi batched
  (`test_batched_simple`). Konstanta 50K/16-shard/800K TPS dihapus.
  Angka finalized TPS resmi tetap `scripts/benchmark_tps.py`.

## Bukti ekuivalensi

Tes `batched/fast/mega/extreme_matches_sequential` menjalankan set tx
campuran yang sama (valid, sequence salah, saldo kurang,
self-transfer, akun penerima baru) di state identik dan membuktikan
status receipt + saldo/sequence akhir sama persis dengan executor
sequential. Extreme tambahan: signature diutak-atik ditolak tanpa
perubahan state pengirim.

## Pengukuran (debug build, VM bersama, 2.000 tx)

In-memory execution, bukan finalized network TPS:

- sequential executor: 2.000 ok, 6,26 ms, ~319.297 tx/s
- batched executor: 2.000 ok, 10,69 ms, ~187.065 tx/s
- verifikasi Ed25519: sequential ~69/s, paralel ~98/s (debug;
  `verify_signature` jalur penuh, bukan angka produksi)

Catatan jujur: pada state in-memory, batched tidak lebih cepat dari
sequential — manfaat batching adalah mengurangi round-trip DB pada
backend Postgres, yang belum terukur di sini (tidak ada Postgres
lokal). Angka di atas tidak boleh dikutip sebagai TPS chain.

## Verifikasi

`cargo test --workspace --locked`: **382 lulus, 0 gagal, 7 ignored**
(lib 101, node bin 247, zkvm_prove 17, pq-ffi 10, nusa-vm 7;
baseline 356 + 26 dari tes baru lib+bin). Examples
`test_batched_simple`, `benchmark_comparison`,
`benchmark_theoretical` dijalankan dan lulus. Scan rahasia diff
bersih. Salinan `archive/rust-core/` + `archive/examples/` dihapus
lokal; snapshot push GitHub tidak bisa menghapus path, jadi salinan
arsip lama di remote menunggu penghapusan fisik via git push biasa.
