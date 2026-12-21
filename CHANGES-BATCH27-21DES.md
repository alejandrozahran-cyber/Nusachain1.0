# Batch 27 — Migrasi storage Postgres → embedded KV (21 Des 2026)

Perubahan arsitektur ini **diotorisasi Direktur (Zahran) pada 21 Desember
2026**: storage node pindah dari Postgres ke embedded key-value
(RocksDB/ekuivalen). Batch ini mengimplementasikannya dengan jalur
rollback penuh ke Postgres.

## Keputusan: redb, bukan crate `rocksdb`

Backend embedded KV yang dipakai adalah **redb** (pure Rust, ACID),
di belakang trait abstraksi `KvStore` (`src/core/kv_store.rs`):

- Crate `rocksdb` adalah build native C++ (bindgen + libclang +
  toolchain C++): risiko build di CI dan di laptop dev utama
  (Windows tanpa toolchain native), plus menit-menit kompilasi C++
  di setiap clean build.
- redb pure Rust: compile di mana pun `cargo` jalan, menyediakan
  persis yang dibutuhkan node — transaksi tulis ACID (batch
  multi-key atomik), crash recovery (transaksi yang belum commit
  tidak pernah terlihat setelah reopen), MVCC read, dan file lock
  single-writer (dua proses tidak bisa membuka file yang sama).
- `WorldState` bergantung pada trait `KvStore`, bukan redb, jadi
  implementasi RocksDB asli bisa dipasang belakangan di belakang
  interface yang sama bila batch mendatang menginginkannya.
  `NUSA_STORAGE=rocksdb` diterima sebagai alias backend embedded KV.

## Desain

- `Backend::Kv` di `src/core/state.rs`: working set adalah
  `MemoryDb` yang sama dengan backend in-memory, jadi **semua**
  cabang `mem()` yang sudah ada melayani backend KV dengan semantik
  identik (akun, blok, tx, module_state/registry, auth nonce,
  pending ops, receipts, stakes, unbonding, epoch, consensus WAL,
  governance). Durability dilapiskan di bawahnya.
- Persistensi: satu key per collection (`col/<name>`), value =
  blob bincode berversi + checksum BLAKE3 (korupsi on-disk =
  gagal start yang keras, bukan state divergen diam-diam).
  Collection berisi `serde_json::Value` disimpan sebagai JSON
  string di dalam blob (bincode tidak mendukung `deserialize_any`).
- Titik commit atomik (satu batch KV = satu transaksi redb):
  - **commit ambient block transaction** — atomik per blok,
    ekuivalen transaksi Postgres sebelumnya;
  - **release module-op savepoint** di luar block transaction —
    ekuivalen savepoint per-op (batch 23);
  - background flusher 250 ms untuk mutasi langsung di luar
    transaksi (klaim auth nonce, admission pending op, consensus
    WAL, save module-state lokal);
  - `persist_kv()` eksplisit (dipakai import snapshot/migrasi).
- **Persist gate**: gate dipegang selama ambient block transaction
  dan selama op savepoint non-ambient; flusher hanya persist bila
  bisa mengambil gate tanpa menunggu. Jadi state blok/op yang
  belum commit **tidak pernah** tertulis ke disk — crash (kill -9)
  di tengah apply membuka kembali state commit terakhir, tanpa
  blok parsial. Rollback = restore clone in-memory; disk tidak
  pernah disentuh selama transaksi.
- Persist menulis hanya collection yang berubah (diff terhadap
  blob terakhir), dalam satu batch atomik. Biaya v1 yang jujur:
  serialisasi O(state) per persist untuk menghitung diff
  (penulisannya sendiri diff-only). Key per-record adalah
  pekerjaan lanjutan, dicatat di bawah.

## Pemilihan backend (`NUSA_STORAGE`)

| Nilai | Backend |
|---|---|
| `postgres` / `pg` | Postgres (legacy, jalur rollback) |
| `rocksdb` / `kv` / `redb` / `embedded` | Embedded KV (redb), file `NUSA_KV_PATH` (default `data/nusa-kv.redb`) |
| tidak diset + `DATABASE_URL` ada | Postgres (node lama tidak pernah diam-diam reset chain) |
| tidak diset + tanpa `DATABASE_URL` | **Embedded KV (default node baru)** |
| nilai lain | gagal start (fail-closed) |

## Migrasi & rollback

Tool baru `migrate_storage` memakai export/import state snapshot
yang sudah ada (format yang sama dengan state sync, ter-MAC bila
`NUSA_SNAPSHOT_MAC_KEY` diset; produksi fail-closed tanpanya).
Import menghitung ulang `module_state_hash` dan rollback sendiri
bila tidak identik; tool menolak menimpa target ber-height > 0
tanpa `--force`. Node harus berhenti selama migrasi.

```bash
# Postgres -> KV
cargo run --release --bin migrate_storage -- --from postgres --to kv
# lalu set NUSA_STORAGE=rocksdb dan start node

# Rollback KV -> Postgres
cargo run --release --bin migrate_storage -- --from kv --to postgres
# lalu set NUSA_STORAGE=postgres dan start node

# Via file snapshot
cargo run --release --bin migrate_storage -- --from postgres --to kv --snapshot snap.json
cargo run --release --bin migrate_storage -- --from snapshot --snapshot snap.json --to kv
```

Catatan jujur soal cakupan snapshot: export/import membawa akun
(balance/nonce/sequence), module_state (termasuk registry kontrak
WASM), auth nonce, validator stakes/unbonding/evidence/epoch, dan
governance. Ia **tidak** membawa riwayat blok/tx lama, block
payload, pending ops, receipts, atau bytecode `wasm_contracts`
(registry-nya ikut; bytecode dimuat ulang dari registry saat
boot) — sama seperti state sync yang sudah ada. Node hasil
migrasi mulai dari tip snapshot; riwayat explorer sebelum height
itu tidak ikut. Ini batas yang sudah ada di format snapshot,
bukan regresi batch ini, dan dicatat sebagai sisa pekerjaan.

## Benchmark finalized TPS (in-process, jujur)

Harness yang sama (`tps_bench`, section storage): 5 blok × 1.000
tx Ed25519, verify paralel + `execute_block_effects` +
`insert_transactions` di dalam satu ambient block transaction +
commit, di mesin ini. Backend memory = baseline in-process
sebelum batch 27 (tanpa durability); KV = commit batch atomik
durable per blok. **Postgres tidak diukur** di harness ini (tidak
ada server PG di sini) — tidak ada angka PG yang diklaim. Ini
angka in-process satu mesin, **bukan** klaim TPS publik dan bukan
pengganti angka finalized 3-validator yang sudah terukur
sebelumnya (~149 TPS).

Hasil terukur (release build, mesin ini, 21 Des 2026):

```
[storage=memory] finalized 5 blocks x 1000 tx: 11509 tx/s (434.45ms total, avg commit 447.80µs/block)
[storage=kv]     finalized 5 blocks x 1000 tx:  8764 tx/s (570.53ms total, avg commit 5.56ms/block)
```

Overhead durability KV ≈ 24% di harness ini; commit atomik
≈5,6 ms/blok (serialisasi diff + fsync redb) pada state sekecil
ini dan akan tumbuh bersama ukuran state (lihat biaya O(state)
di atas). Angka ini membuktikan commit KV bukan bottleneck di
skala sekarang, bukan klaim TPS publik.

## Explorer

Endpoint explorer yang sebelumnya raw SQL Postgres-only (tx per
blok, success receipt, riwayat tx per alamat) sekarang punya
fallback accessor `WorldState` (`txs_at_height`, `ops_at_height`,
`address_history`) sehingga berfungsi identik di backend KV.

## Compose / env

- `docker-compose.yml`: `NUSA_STORAGE` + `NUSA_KV_PATH`
  diteruskan ke `nusa-node` (file KV di volume `./data` yang
  sudah ada); service `postgres` dipertahankan untuk deployment
  lama + rollback. Compose yang sudah jalan tidak berubah
  perilakunya (DATABASE_URL tetap diset → tetap Postgres sampai
  operator migrasi + set `NUSA_STORAGE=rocksdb`).
- `.env.example`: section Storage baru dengan langkah migrasi.

## Test

Baru: 2 test `kv_store` (batch atomik + reopen, transaksi belum
commit tidak terlihat setelah reopen) dan 7 test batch 27 di
`state.rs` (aturan pemilihan storage; persist lintas reopen;
commit ambient persist vs rollback tidak; crash di tengah ambient
menyisakan commit terakhir — termasuk flusher yang tertahan gate;
op savepoint rollback/release; **ekuivalensi import snapshot**:
state hash, balance, nonce, dan module registry identik setelah
migrasi + durable setelah reopen; collection korup fail-closed).

## Sisa / belum

- Key per-record (menghilangkan serialisasi O(state) per persist)
  — optimasi lanjutan; format blob berversi siap untuk itu.
- Snapshot migrasi tidak membawa riwayat blok/tx/payload/receipts
  lama (batas format snapshot yang sudah ada, lihat di atas).
- Postgres belum diukur ulang berdampingan di harness yang sama
  (butuh server PG); angka finalized publik tetap angka
  3-validator lama sampai diukur ulang di atas KV.
- Service `postgres` di compose masih selalu start (proteksi
  deployment lama); menjadikannya profile opsional setelah semua
  node migrasi adalah langkah ops terpisah.
- Dual-write Postgres+KV tidak dibangun: migrasi snapshot +
  rollback snapshot dipilih karena lebih sederhana dan terverifikasi
  hash; dual-write menambah permukaan divergensi.
