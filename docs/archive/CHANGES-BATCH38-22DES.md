# Batch 38 — Root Merkle incremental (dirty-leaf) + fail-closed producer/epoch (22 Des 2026)

Sisa batch 37 ditutup: `state_merkle_root` tidak lagi
O(state) tiap hitung hash di backend memory/KV. Plus tiga
gap fail-closed kelas yang sama (error ditelan jadi nilai
kosong/nol). Tanpa anti-spam fee (dicoret Founder), tanpa
QRIS/VPS/testnet, tanpa menyentuh zahran-2-chain, tanpa
keputusan Founder yang diambil sepihak. Skema hash
ter-commit TIDAK berubah: root/proof byte-identik dengan
full build batch 34.

## 1. IncrementalTree (src/core/merkle.rs)

Tree mutable dengan root/proof identik `MerkleTree::build`
(sorted-leaf positional, odd-tail duplicate):

- Update value-only: O(dirty · log n) node hash. Terukur:
  2 leaf kotor di 4096 leaf = ≤24 node; 10 leaf kotor di
  50 ribu akun = 132 node.
- Insert/delete menggeser posisi leaf, jadi level
  di-suffix-rebuild dari index terdampak pertama memakai
  leaf hash ter-cache — leaf tak berubah tidak pernah
  di-hash ulang, canonical value-nya tidak dibangun ulang.
  Append di ujung = O(log n) node.
- Key/value `Arc`-shared: clone tree = pointer bump +
  memcpy level hash (copy-on-write snapshot).
- Canonical value dipertahankan maks 32 MiB untuk proof;
  di atas itu value dibuang (root tetap incremental,
  proof fallback full rebuild — aturan oversized batch 37).
- `IncrementalStats` terukur (leaves_changed,
  nodes_recomputed, keyset_changed) — regresi ke full
  rebuild akan menggagalkan test, bukan diam-diam makan TPS.

## 2. Dirty-tracking Merkle + tree di dalam MemoryDb

- Koleksi tracked (batch 35) dapat set dirty kedua khusus
  Merkle, terpisah dari dirty persist (persist KV tidak
  lagi bisa menghapus marker yang belum dikonsumsi root).
  Opt-in hanya koleksi yang masuk entries: accounts,
  module_state, validator_stakes, unbonding,
  slashed_evidence, governance_proposals/votes.
- Tree tinggal DI DALAM `MemoryDb` (`Arc`, tidak
  diserialisasi): clone ambient/op-snapshot/state-snapshot
  membawa pasangan tree+dirty bersama, rollback/restore
  mengembalikan pasangan yang cocok — tidak ada hook
  invalidasi yang bisa lupa. Update saat tree ter-share
  (snapshot/proof-cache) = clone copy-on-write sekali.
- Root path: di bawah lock db (atomik terhadap mutasi,
  lock-hold O(dirty) bukan O(state) clone), kumpulkan
  dirty leaf via konstruktor entry yang SAMA dengan full
  scan (`merkle_*_entry`), apply, bersihkan marker.
  Proposal/vote: append = upsert ekor; shrink/replace/
  tally-iter_mut = diff kategori penuh (leaf basi dihapus,
  tidak bangkit lagi). Leaf `validators` satu leaf.
  Leaf `scheme` dicek tiap root (env chain/genesis).
  Key local-only tidak pernah masuk tree.
- Fail-closed: tree hanya dipercaya bila tracking aktif
  di semua koleksi relevan sejak tree dibangun; kalau
  invariant itu dilanggar jalur konstruksi baru, root
  full-rebuild. Setelah boot/load/deserialize tree kosong
  → satu full build, lalu incremental.
- Proof path (`state_merkle_proof`,
  `..._proof_with_value`, `..._proof_for_root` miss)
  memakai tree incremental yang sama; cache per-root
  batch 37 sekarang Arc-share tree itu (tanpa clone
  O(state)), semantik exact-root/Diverged dipertahankan.
- `merkle_root_stats()` = (full_builds,
  incremental_updates, leaves_changed, nodes_recomputed)
  terukur untuk test/status.
- Postgres: tidak ada dirty-tracking di atas tabel SQL,
  full scan tetap (batas jujur; backend default KV
  incremental). Tree hasil build PG tetap di-cache untuk
  proof O(log n).

Pengukuran jujur (release, test ignored
`bench_incremental_root_50k_accounts`, mesin ini):
full build 50 ribu akun 116 ms → incremental 10 dirty
1,5 ms (termasuk clone copy-on-write karena proof-cache
memegang tree sebelumnya) → 1 insert 5,9 ms. Ini biaya
root per blok, bukan klaim TPS finalized; TPS tetap
dibatasi hal lain (clone MemoryDb per ambient tx,
eksekusi, konsensus) dan tidak diklaim naik sekian kali.

## 3. Fail-closed: producer prev-hash + derivasi epoch

- Producer: `module_state_hash_prev` dulu
  `unwrap_or_default()` — hash gagal = payload commit ke
  prev-hash kosong, chain lokal maju di atas payload yang
  ditolak semua peer. Sekarang blok dibatalkan + log,
  tx/op tetap antre (peek, bukan drain), retry window
  berikutnya.
- Derivasi epoch set (producer + p2p snapshot path):
  `list_validator_stakes().unwrap_or_default()` dulu
  mempersist epoch set dari daftar stake kosong bila read
  gagal — divergensi quorum se-epoch penuh vs peer yang
  membaca stake asli. Sekarang error dipropagasi: blok
  boundary rollback + retry. Caller read-only
  (`derive_validator_set`, fallback `active_set_and_weights`
  tanpa epoch row) tetap fallback static set demi liveness
  tapi sekarang log keras, tidak senyap.
- `list_validator_stakes`/`list_unbonding` (PG): stake/
  amount tak ter-parse dulu jadi 0 diam-diam (epoch set +
  leaf `validators` ter-commit salah vs node memory/KV).
  Sekarang error eksplisit. Situs parse-senyap PG lain di
  jalur eksekusi masih ada — dicatat di sisa, tidak
  disapu membabi buta di batch ini.

## Test

Baru 6 + 1 bench ignored:

- merkle: ekuivalensi incremental vs full build (root +
  semua proof + value) atas 60 ronde insert/update/delete
  deterministik melewati ganjil/genap/kosong/satu-leaf;
  node terukur value-only/append.
- state: ekuivalensi root vs full-build oracle tiap
  langkah mutasi campuran (200 akun, module, local-only,
  insert akun/module, stake/unstake, proposal/vote/
  transisi) + statistik (1 full build, leaf/node persis
  dirty); rollback ambient + op-savepoint mengembalikan
  root ter-commit tanpa full rebuild; import snapshot ke
  state ber-tree lain (leaf basi terhapus dari root DAN
  proof) + restart KV (satu full build, lalu incremental);
  proof path batch 36/37 dari tree incremental.

Workspace (`cargo test --workspace`, semua target):
**713 passed / 0 failed / 11 ignored** (termasuk bench
ignored baru; angka batch 37 = 701/9 dengan metode hitung
yang sama, selisih di luar 6 test baru tidak ditelusuri
lebih jauh di batch ini).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  head batch ini belum teramati saat tulis.
- Postgres root tetap full scan O(state); incremental
  hanya memory/KV (default).
- Clone `MemoryDb` per ambient tx / op savepoint masih
  O(state) — bottleneck TPS berikutnya yang jujur, belum
  disentuh (perlu desain copy-on-write koleksi, bukan
  tambalan).
- Parse-senyap PG lain (`unwrap_or(0)` di jalur eksekusi
  stake/unbonding/balance) belum disapu; dua situs yang
  memberi makan epoch set + leaf validators sudah
  fail-closed di batch ini.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal.
