# Batch 28 — KV per-record keys + Merkle state root/proof (21 Des 2026)

## Per-record KV (menghilangkan write amplification O(state))

Format batch 27 (`col/<name>` satu blob per collection) diganti
per-record: `rec/<collection>/<key-ter-escape>` → blob v2
`[version][blake3 checksum][bincode]`, satu record per
akun/blok/tx/kontrak/module-state/auth-nonce/block-data/
pending-op/receipt/stake/unbonding/evidence/epoch/WAL/
proposal/vote (+ counters). Persist sekarang menulis **hanya
record yang berubah + menghapus record yang hilang**, dalam
satu batch atomik redb yang sama (commit point per blok /
savepoint / flusher tidak berubah; persist gate anti-
uncommitted tidak berubah).

- Key di-escape (`%XX` untuk byte di luar `[A-Za-z0-9._-]`)
  sehingga key adversarial berisi `/`/`%`/spasi tidak bisa
  bertabrakan atau lolos ke collection lain (test round-trip).
- Vec collection key by index zero-padded; index gap saat load
  = fail-closed (record hilang tidak diam-diam memendekkan).
- Collection tak dikenal / key malformed / checksum rusak =
  fail-closed, tidak pernah di-skip diam-diam.
- **Migrasi format otomatis**: store batch-27 (`col/` saja)
  dimuat via jalur legacy; persist pertama menulis semua
  `rec/` dan menghapus semua `col/` dalam **satu batch atomik**
  — crash di tengah menyisakan format lama utuh atau format
  baru utuh. Kedua format hadir bersamaan = ambigu = tolak start.
- Bukti write-amplification (test): 200 akun, ubah 1 saldo →
  tepat **1 record** tertulis; tanpa perubahan → 0; auth-nonce
  + module-state → 2.

Biaya jujur yang tersisa: persist masih meng-encode + diff
semua record di RAM (CPU O(state), tanpa tulis disk untuk yang
tak berubah). Dirty-tracking lewat semua situs mutasi `mem()`
adalah langkah berikutnya. Tradeoff terukur di harness kecil:
commit KV 23,97 ms/blok (5×1000 tx, banyak record kecil baru)
vs 5,56 ms/blok format blob batch 27 — per-record kalah di
state kecil/append-heavy, menang saat state besar tapi yang
berubah per blok sedikit (kasus produksi jangka panjang).
Finalized in-process harness: memory 10.371 tx/s, KV 8.418
tx/s (bukan klaim TPS publik; angka 3-validator ~149 tetap
angka finalized publik sampai diukur ulang).

## Merkle state root + inclusion proof

Modul baru `src/core/merkle.rs`: binary Merkle tree BLAKE3
domain-separated (leaf/node/empty) atas entry kanonis yang
sama dengan input `module_state_hash` (akun
`balance|nonce|sequence`, module snapshot non-local-only,
validator set, governance proposal/vote). Proof O(log n),
verifikasi fail-closed (sisi sibling harus cocok paritas
index, panjang proof harus tepat depth, hex malformed ditolak).

- `WorldState::state_merkle_root()` / `state_merkle_proof(key)`
  (backend memory/KV; Postgres error jujur, bukan root palsu).
- Diekspos read-only di `GET /module/state-hash` sebagai
  `merkle_root` + `merkle_root_committed: false`.
- **Belum** menggantikan `module_state_hash` sebagai hash
  yang di-commit konsensus: itu perubahan consensus-breaking
  yang harus mendarat bersama genesis/config binding +
  upgrade terkoordinasi, bukan sepihak di batch ini.

## Test

Baru 9: merkle deterministik urutan-input, proof semua leaf
(1/2/3/5/17/100), adversarial proof (nilai/key/root salah,
sisi dibalik, proof dipotong/diperpanjang, sibling ditamper,
hex rusak, leaf-vs-node confusion), empty/single; KV
per-record write count + deletion, migrasi legacy atomik,
format campuran + collection tak dikenal fail-closed, key
adversarial round-trip, state merkle root deterministik +
proof verify. Test korupsi batch 27 diperbarui ke record key.

Workspace: **656 passed / 0 failed / 9 ignored**.

## Sisa / belum

- Dirty-tracking mutasi (hilangkan scan encode O(state) CPU).
- Merkle root jadi committed hash: menunggu genesis/config
  binding + keputusan upgrade terkoordinasi (batch 30 arahnya).
- Postgres belum punya merkle root (error jujur).
- Chunking record append-heavy (tx/receipt history) bila
  commit kecil-state perlu ditekan lagi.
