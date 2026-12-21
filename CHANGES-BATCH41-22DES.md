# Batch 41 — Handler RPC bedakan absen vs korup (404/500, -32603) + root Postgres tree-incremental (22 Des 2026)

Sisa batch 40 ditutup: handler display RPC tidak lagi
mengaburkan row korup dengan data absen, dan langkah
tree root Postgres jadi incremental. Audit jalur yang
sama menemukan beberapa celah yang batch 40 lewatkan
(admission raw/eth, guard import snapshot, guard
clobber migrasi) — semua ditutup di batch ini. Tanpa
anti-spam fee (dicoret Founder), tanpa QRIS/VPS/testnet,
tanpa menyentuh zahran-2-chain, tanpa keputusan Founder
yang diambil sepihak. Skema hash ter-commit, format
persist KV/PG, dan semantik data-absen API tidak berubah.

## 1. Admission raw/eth: korup ≠ alamat baru (keamanan)

`admit_tx` (jalur `nusa_sendRawTx` + `eth_sendRawTransaction`)
masih memakai wrapper `Option` lama: row pengirim korup
terbaca absen, dan jalur eth non-strict lalu menganggapnya
alamat baru sequence 0 / balance 0 — jendela replay yang
batch 40 tutup untuk `nusa_sendTx` tapi terlewat di sini.
Sekarang `try_get_balance_and_sequence`: korup = error,
absen strict = "Sender not found", absen eth = tetap 0/0.

## 2. Handler display: absen vs korup terbedakan

Semantik absen dipertahankan persis (404 / null / 0 sesuai
API masing-masing); korup/DB-error sekarang eksplisit:

- JSON-RPC eth (`eth_blockNumber`, `eth_getBalance`,
  `eth_getTransactionCount`, `eth_getTransactionByHash`,
  `eth_getTransactionReceipt`, `eth_getBlockByNumber/Hash`)
  dan nusa (`nusa_getBalance/Sequence/Tx/Block/LatestBlock`,
  re-read balance faucet pasca-mint): korup = error
  `-32603` (internal), absen tetap null/0. Blok eth yang
  tx-nya gagal dimuat = error, bukan blok kosong palsu.
- Explorer HTTP (`/explorer/block/{h}`,
  `/explorer/address/{a}/history`): blok absen 404,
  korup/DB-error 500. Query PG yang gagal tidak lagi
  jadi list kosong; row tak ter-decode / sequence-height
  negatif = 500; bind height checked (`height as i64`
  yang wrap ke negatif di raw SQL explorer ikut ditutup).
  Payload absen tetap op-list kosong, receipt absen
  tetap `success: null` — tidak difabrikasi.
- `/module/state-hash`: korup = 500 (dulu field null di
  atas DB rusak); root dihitung SEKALI (dulu
  `module_state_hash()` + `state_merkle_root()` = dua
  kali komputasi root per request, padahal identik sejak
  batch 34).
- `/v1/state/proof`: tip absen tetap 409, tip korup 500.
- Shielded deposit/withdraw/stats, bridge escrow unlock,
  GameFi (tournament/staking-reward/lootbox pool +
  purchase height), lending `asset_balance` +
  `current_block` (13 pemanggil; `list_pools` kini
  fallible, route-nya 500), marketplace buyer check:
  pre-check balance/height korup = error, bukan 0/height
  genesis palsu. Klaim UBI: tip korup tidak lagi mem-pin
  klaim ke height 0.

## 3. Guard konsensus/migrasi yang bisa di-bypass row korup

- `import_certified_snapshot`: tip korup terbaca "tidak
  ada tip" → guard snapshot-tidak-lebih-baru ter-bypass.
  Sekarang error.
- `recover_consensus_wal`: tip korup terbaca height 0 →
  keputusan restore WAL salah. Sekarang error.
- `migrate_storage`: tip target korup terbaca height 0 →
  guard refuse-to-clobber ter-bypass. Sekarang migrasi
  ditolak.
- `export_certified_snapshot`, miner, `build_proposal`
  (tip_ts), producer start/`get_current_block_number`
  (kini fallible; tanpa pemanggil produksi), `main`:
  tip korup error/log eksplisit, bukan genesis palsu.
  `status_json` menambah field aditif `tip_error`
  (height null + tip_error terisi = korup, beda dari
  chain kosong). Gossip status/proposal/tick yang sudah
  fail-closed lewat wrapper (korup = tidak broadcast/
  tidak vote) tidak diubah.

## 4. Root Postgres: tree-incremental via diff

Postgres tidak punya dirty-tracking atas tabel SQL, jadi
scan entry tetap O(state) — itu batas jujurnya, tidak
disembunyikan. Yang jadi incremental adalah langkah
tree-nya: `IncrementalTree::diff_updates` (merge-walk
kunci terurut, O(n) banding byte, TANPA hashing leaf tak
berubah; duplikat last-wins seperti `build`; values
terbuang karena oversized = `None` → full build,
fail-closed) + `apply_updates` atas tree PG terakhir
yang di-cache (`pg_tree`, copy-on-write agar proof-cache
root lama tetap melayani rootnya). Root byte-identik
dengan full build — diff selalu terhadap entry set
lengkap saat ini, jadi base tree basi/rollback hanya
membuat diff lebih besar, tidak pernah root salah.
Dipakai di `state_merkle_root` + ketiga jalur proof PG;
counter full/incremental yang sama mencatat jalurnya.
Penghematan: hashing leaf+node O(n) per root → O(dirty·
log n); scan + kanonikalisasi PG tetap O(state) per
root (dirty-tracking SQL penuh = churn tersendiri di
semua jalur mutasi, bukan batch ini). Backend default
KV tetap incremental penuh sejak batch 38.

## Test

Baru 2: `diff_updates_then_apply_equals_full_build`
(insert/update/delete/duplikat/shuffle/empty, root =
full build, diff ulang = kosong) dan
`batch41_absent_semantics_preserved` (explorer 404/400,
alamat tak dikenal 200/0/kosong, nusa/eth absen null/0
tanpa error). Jalur korup 500/-32603 butuh row Postgres
untuk dikorupsi — tidak ada server PG di harness ini
(sama seperti batch 38–40); penolakan row korup di level
konversi sudah ter-unit-test sejak batch 40, batch ini
menguji semantik absen tidak berubah + ekuivalensi diff.

Workspace (`cargo test --workspace --all-targets`):
**742 passed / 0 failed / 13 ignored** (batch 40:
739/0/13; +3 = 2 test baru, satu terhitung di lib+bin).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI
  remote head batch ini belum teramati saat tulis.
- Postgres: scan entry root tetap O(state) (tree-nya
  incremental); dirty-tracking SQL penuh belum.
- Wrapper `Option` lama kini hanya tersisa di jalur
  fail-closed (gossip/proposal/tick p2p: korup = diam/
  tidak vote), benchmark-only executor
  (block_stm/extreme/mega/batched, tps_bench), dan test.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider,
  bridge withdraw, GameFi, EVM, testnet publik, audit
  eksternal.
