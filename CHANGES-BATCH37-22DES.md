# Batch 37 — Cache proof Merkle per-root + mirror ambient andal (22 Des 2026)

Dua sisa batch 36 ditutup, plus dua gap fail-closed kelas
yang sama (error ditelan diam-diam). Tanpa anti-spam fee
(dicoret Founder), tanpa QRIS/VPS/testnet.

## 1. Cache tree proof per-root

Proof light-client tidak lagi O(state) tiap request:

- `WorldState` menyimpan cache per-root (tree + value
  kanonik), dibagi semua clone, maks 4 root, maks 32 MiB
  per entri / 64 MiB total (LRU). State lebih besar dari
  cap per-entri tidak di-cache — proof-nya rebuild seperti
  sebelumnya, bukan gagal.
- Cache terisi saat tree memang sudah dibangun:
  `state_merkle_root`/`module_state_hash` (jalur commit
  blok/proposal) dan proof-miss yang root-nya cocok.
  Entries dikonsumsi (tanpa clone O(state) tambahan di
  jalur hash).
- `state_merkle_proof_for_root(committed_root, key)`:
  cache hit = proof O(log n), tetap benar walau state
  lokal sudah bergerak melewati tip — proof terikat ke
  root yang diminta, bukan state saat ini. Cache miss +
  state bukan di root itu = `Diverged` fail-closed
  (semantik 409 batch 36 dipertahankan). Key absen di
  root itu = `None` (404). Self-verify tetap jalan di
  kedua jalur.
- Tree spekulatif/belum ter-commit boleh masuk cache tapi
  hanya pernah dilayani bila root-nya persis root yang
  diminta endpoint (root ter-commit di tip) — tidak ada
  jalur melayani proof terhadap root tak ter-commit.
- Endpoint `/v1/state/proof` memakai jalur ini; semaphore
  konkurensi + cap key/value batch 36 tetap.
- `merkle_proof_cache_stats()` = (root ter-cache, hits,
  misses) terukur, bukan estimasi.

Batas jujur: `state_merkle_root` sendiri masih O(state)
tiap hitung hash (entries dibangun ulang) — cache ini
menghilangkan rebuild di jalur proof, bukan di jalur
hash. Root pertama setelah restart / setelah eviction
tetap satu kali build O(state).

## 2. Mirror ambient andal (try_lock dicabut)

Snapshot ambient memory/KV pindah keluar dari tokio mutex
`inner` ke slot std-mutex `ambient_snapshot` (pola yang
sama dengan op-snapshot batch 36). `AmbientTx::Memory/Kv`
sekarang hanya marker (+ gate KV).

- Mirror tidak lagi `try_lock` + skip diam-diam saat lock
  ambient dipegang (`with_db_unit` body, seksi
  begin/commit/rollback).
- Admission (`persist_pending_op`, `delete_pending_ops`,
  `save_consensus_wal`) sekarang satu unit atomik
  `admission_mutate`: live + snapshot ambient + semua
  op-snapshot di bawah urutan lock yang sama
  (ambient → op-snapshots → live) yang dipakai
  begin-clone dan rollback-restore. Admission yang balapan
  dengan rollback tidak bisa lagi mendarat di live state
  yang kemudian di-wipe restore (mirror target-nya sudah
  terambil) — terbukti test race 30 putaran ambient +
  30 putaran op-savepoint.
- Restore op-savepoint (rollback + Drop) juga di bawah
  lock op-snapshot; begin op-savepoint clone+push di
  bawah lock yang sama.
- Drop `AmbientTxGuard` memory/KV restore sinkron dari
  slot std-mutex, tidak tergantung memenangkan lock tokio
  yang sedang dipegang pihak lain.
- Rollback ambient dengan snapshot hilang = error
  eksplisit, bukan menebak.

## 3. GetBlocks: payload korup tidak lagi dilewati diam-diam

Handler sync P2P dulu `filter_map(...ok())` + error load
`unwrap_or_default()`: payload tersimpan yang korup
dilewati senyap, peer menerima batch tidak kontigu dan
apply-nya gagal di celah tanpa jejak di node penyaji.
Sekarang `parse_sync_payloads` menyajikan hanya prefix
kontigu yang utuh, berhenti di payload korup pertama
(termasuk height payload != height row), dan caller
me-log keras height + error-nya. Error load juga di-log.

## 4. Miner: kegagalan unbonding tidak ditelan

`mine_block_in_tx` dulu `let _ = process_unbonding(...)`:
blok tetap ditambang tanpa release unbonding yang matang
— divergensi dari node yang menerapkannya, stake macet
tanpa jejak. Sekarang error dipropagasi seperti jalur
apply konsensus (`module_log` memakai `?`); round
di-rollback utuh.

## Test

Baru 9 (6 state lib, 3 p2p) + 1 test endpoint batch 36
diperbarui ke semantik cache: proof root ter-commit
dilayani dari cache setelah state bergerak (value
ter-commit, verifikasi vs root, hit terhitung), root tak
dikenal = Diverged, eviction LRU melewati cap, mirror
ambient saat lock `inner` dipegang, race admission vs
rollback ambient/op-savepoint 30+30 putaran, drop-restore
guard saat lock dipegang, prefix kontigu sync payload
korup/height-mismatch/utuh.

Workspace (`cargo test --workspace`, jumlah semua target):
**701 passed / 0 failed / 9 ignored** — 9 test baru batch
ini di atas baseline head c5d2140 (angka 686 di dokumen
batch 36 memakai metode hitung yang lebih sempit).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  head batch ini belum teramati saat tulis.
- `state_merkle_root` masih O(state) tiap hitung hash;
  cache batch ini hanya jalur proof. Dirty-tracking root
  inkremental adalah optimasi berikutnya, bukan keamanan.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal.
