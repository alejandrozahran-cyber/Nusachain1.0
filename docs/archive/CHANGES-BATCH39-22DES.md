# Batch 39 — Clone MemoryDb copy-on-write (sharded) + sapu parse-senyap PG jalur eksekusi (22 Des 2026)

Dua sisa batch 38 ditutup: clone `MemoryDb` per ambient tx /
op-savepoint tidak lagi O(state), dan parse-senyap Postgres
di jalur eksekusi tidak lagi mengubah nilai korup jadi 0.
Tanpa anti-spam fee (dicoret Founder), tanpa QRIS/VPS/
testnet, tanpa menyentuh zahran-2-chain, tanpa keputusan
Founder yang diambil sepihak. Semantik snapshot/rollback,
skema hash ter-commit, dan format persist KV/PG tidak
berubah.

## 1. Copy-on-write sharded collections (src/core/state.rs `mod tracked`)

Sebelumnya: `begin_ambient_tx` dan SETIAP
`begin_op_savepoint` (per module op) deep-clone seluruh
`MemoryDb` — semua akun, transaksi, blok, module_state
JSON. Biaya per blok dan per op tumbuh O(state) selamanya;
ini bottleneck TPS L1 yang tersisa setelah root Merkle
incremental batch 38 (dan ikut membebani L2/L3 yang
eksekusinya lewat module op + savepoint yang sama).

Sekarang payload tiap koleksi tracked hidup di shard/chunk
`Arc`:

- `TrackedMap`/`TrackedSet`: 1/16/64/256 shard
  `Arc<HashMap/HashSet>` adaptif ukuran (target ±256
  entri/shard), split amortized saat tumbuh — termasuk
  tumbuh lewat `entry()` (jalur `create_account`), bukan
  cuma `insert`. Routing shard pakai FNV-1a fixed-seed
  (`DefaultHasher` random-keyed per instance, akan
  merutekan insert/lookup ke shard berbeda); assignment
  murni lokal proses, tidak dipersist dan tidak masuk
  state hash. Urutan iterasi memang sudah tidak
  terdefinisi sejak HashMap; semua konsumen yang peduli
  urutan sudah sort.
- `TrackedVec`: chunk `Arc<Vec>` 512 elemen; push melawan
  tail ter-share clone maks 1 chunk, bukan seluruh riwayat
  blok. `iter_mut` (tally governance/slash unbonding,
  jarang) clone chunk ter-share sekali.
- Dirty set + merkle-dirty set juga `Arc`-shared: clone
  snapshot = pointer bump saja; mark pertama setelah
  snapshot clone set-nya sekali (O(changed)). Savepoint
  per op di tengah blok dengan banyak key kotor tetap
  O(1) untuk dibuka.
- Mutasi pertama pada shard ter-share clone shard itu
  saja (`Arc::make_mut`); shard tak tersentuh tidak
  pernah di-clone. Blok menyentuh T akun membayar maks
  min(T, jumlah shard) clone shard sekali, berapa pun op
  savepoint yang dibuka. Remove key absen hanya tombstone
  dirty, tidak clone shard.
- Isolasi snapshot PERSIS semantik deep-clone lama:
  snapshot tidak pernah melihat mutasi live berikutnya,
  admission mirror (`persist_pending_op`,
  `delete_pending_ops`, WAL) ke ambient/op snapshot
  berperilaku identik, rollback/restore mengembalikan
  pasangan data+dirty+tree Merkle yang cocok. Test
  ambient/op/mirror/race batch 35–38 hijau tanpa diubah.
- Serialize/deserialize format sama (map/set/vec polos);
  deserialize tetap `full = true` fail-closed.

Pengukuran jujur (release, test ignored
`bench_cow_snapshot_clone_50k_accounts`, mesin ini):
100 snapshot clone di 50 ribu akun = 3,1 ms total (±31 µs/clone, sebelumnya deep-clone seluruh state tiap clone); 100× ambient begin + 10 transfer + rollback = 22,8 ms total (±0,23 ms/siklus). Ini biaya snapshot per blok/op, bukan
klaim TPS finalized; TPS tetap dibatasi eksekusi,
konsensus, dan persist, dan tidak diklaim naik sekian
kali. Yang terukur struktural di test: clone 20 ribu akun
men-share semua shard, mutasi 1 akun meng-unshare tepat
1 shard, push blok meng-unshare tepat 1 chunk.

## 2. Parse-senyap PG jalur eksekusi → fail-closed

Helper baru `pg_u128_str` / `pg_u128_dec` /
`pg_u64_nonneg`: nilai korup/negatif/fraksional/overflow
di kolom numerik PG adalah state korup, bukan nol —
node memory/KV tidak bisa merepresentasikannya, jadi
menolkan diam-diam = divergensi. Semua situs eksekusi
berikut sekarang error eksplisit (ambient tx/op savepoint
rollback, blok retry, bukan commit state menyimpang):

- Transfer/fee/NUSA tx PG: balance/nonce `BigDecimal`
  dan sequence negatif.
- Stake: balance tak ter-parse (dulu 0 = insufficient
  palsu), total stake hasil RETURNING. Unstake, slash,
  unsuspend, unjail: stake + height negatif (dulu height
  0 = cooldown selalu lolos).
- Slash unbonding: amount tak ter-parse dulu jadi 0 →
  cut 0 → sisa 0 → **row dihapus, dana musnah**. Sekarang
  error sebelum row disentuh.
- Liveness: signed/missed negatif dulu di-clamp 0 =
  window reset, jail bisa dihindari.
- `process_unbonding`: semua amount divalidasi sebelum
  credit/delete row mana pun (dulu receipt melaporkan 0
  sementara SQL mengkredit numerik mentah).
- `list_validator_stakes`/`list_unbonding`: height/
  counter/release_height negatif error (melengkapi
  parse stake/amount batch 38; release 0 palsu = langsung
  bisa dicairkan + leaf validators salah).
- Epoch: `parse_epoch_weights_json` sekarang `Result` —
  weight korup dulu di-`filter_map` hilang (quorum
  berubah vs node lain), `suspended` korup dulu jadi
  kosong (**validator ter-slash masuk lagi**), validators
  JSON korup di `load_validator_epoch` dulu jadi set
  kosong. Legacy `'{}'` dan bare-map tetap dimuat.
  Export snapshot epoch korup gagal (tidak lagi export
  set kosong di bawah MAC valid); import PG tidak lagi
  `filter_map` weight.
- Governance PG: amount proposal korup dulu 0 —
  execute/cancel di 0 menandai proposal terminal dan
  **mengunci escrow selamanya**. Sekarang error sebelum
  transisi status.
- Tokenomics/UBI `from_json` (module_state ter-replikasi,
  semua backend): field hadir-tapi-korup dulu default 0 —
  `last_reward_height` reset 0 = **re-mint reward blok
  lama**, `last_claim_ts` korup = cooldown UBI bypass
  (double claim), entri `used_proof_ids` non-string
  dibuang = proof bisa dipakai ulang (Sybil). Field
  absen tetap default legacy.

Yang SENGAJA tidak diubah batch ini: jalur baca
ber-signature `Option` (get_block/get_tx/metrics/receipt,
sequence di `get_balance_and_sequence`) masih clamp
negatif→0 untuk display; jalur apply-nya sudah
fail-closed di atas, jadi tidak bisa dieksekusi di atas
nilai korup. Mengubah signature baca itu API change
tersendiri. Export snapshot akun/auth/stake height
negatif juga masih clamp (hash check import menangkap
sebagian besar; epoch sudah fail-closed).

## Test

Baru 6 + 1 bench ignored:

- COW: clone share semua shard/chunk; mutasi 1 akun
  unshare tepat 1 shard + snapshot utuh; insert/entry/
  remove-absen; push blok unshare tepat 1 chunk; growth
  split 30 ribu key tetap ketemu semua + round-trip
  serde `full`; growth via `entry()` ikut sharding.
- Parser PG: tolak negatif/fraksional/overflow/kosong,
  terima integer valid termasuk `42.0`.
- Epoch weights korup (v1/bare/suspended/non-object)
  error, legacy kosong/bare valid tetap lolos.
- Tokenomics/UBI korup error, absen default, round-trip
  valid lolos.
- Governance amount korup error.

Workspace (`cargo test --workspace --all-targets`):
**735 passed / 0 failed / 13 ignored** (batch 38
melaporkan 713/11 dengan metode hitung yang sama;
selisih di luar 6 test baru + 1 bench ignored tidak
ditelusuri lebih jauh di batch ini).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  head batch ini belum teramati saat tulis.
- Postgres root tetap full scan O(state); incremental
  hanya memory/KV (default). COW batch ini hanya
  memory/KV (PG pakai transaksi SQL asli, memang tidak
  clone).
- Bottleneck berikutnya yang jujur: `iter_mut` vec
  (tally/slash) clone chunk ter-share; module_state JSON
  besar di-clone per save module (bukan per snapshot
  lagi); eksekusi/consensus/persist per blok.
- Parse-senyap jalur baca `Option` + export non-epoch
  (di atas) belum disapu; butuh API change.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider,
  bridge withdraw, GameFi, EVM, testnet publik, audit
  eksternal.
