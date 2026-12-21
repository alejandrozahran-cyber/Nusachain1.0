# Batch 40 — Parse-senyap jalur baca `Option` + export non-epoch fail-closed (API aman) + harness TPS jujur (22 Des 2026)

Sisa batch 39 ditutup: jalur baca ber-signature `Option`
dan export snapshot non-epoch tidak lagi mengubah nilai
korup Postgres menjadi 0/genesis palsu. Tanpa anti-spam
fee (dicoret Founder), tanpa QRIS/VPS/testnet, tanpa
menyentuh zahran-2-chain, tanpa keputusan Founder yang
diambil sepihak. Skema hash ter-commit, format persist
KV/PG, dan signature publik lama tidak berubah.

## 1. API baca fallible `try_*` + wrapper lama fail-closed

Implementasi utama sekarang fallible
(`src/core/state.rs`): `try_latest_block`,
`try_get_balance`, `try_get_balance_and_sequence`,
`try_get_sequence`, `try_get_nonce`, `try_get_block`,
`try_get_block_by_hash`, `try_get_tx`,
`try_get_chain_metrics` — semua
`Result<Option<…>, String>` (metrics `Result<(u128,u128)>`).
`Err` = row korup / DB error, `Ok(None)` = memang absen.
Validasi: height/tx_count/sequence negatif, balance/
nonce/amount/fee negatif/fraksional/overflow, aggregate
metrics negatif — semua error eksplisit, tidak di-clamp.

Wrapper lama (`latest_block`, `get_balance`, dst —
ratusan pemanggil) signature-nya tetap, tapi sekarang
log keras + `None` saat korup, bukan nilai palsu:
tip korup tidak lagi terbaca genesis height 0, sequence
korup tidak lagi 0 (dulu bisa meloloskan replay
sequence-0 di admission RPC), balance korup tidak lagi
0. Pemanggil lama yang memperlakukan `None` sebagai
"tidak bisa lanjut" (producer, proposal/consensus tick
p2p, handler display RPC → 404) otomatis fail-closed.

Pemanggil kritis dimigrasi ke `try_*` agar korup vs
absen terbedakan di error-nya: `insert_block` (tip korup
error, bukan jalur genesis), `ensure_genesis_block`
(tip tak terbaca → tolak insert genesis),
`export_state_snapshot`, `apply_block_payload` (p2p),
`produce_block_internal` (producer), admission tx RPC
(sequence+balance), `/metrics` (500, bukan gauge (0,0)
palsu), GameFi lootbox reveal, `supply_summary`, klaim/
info/status UBI, dan cek balance proposer/voter
governance (absen tetap 0 sah, korup error).

Jalur `Result` yang masih clamp ikut disapu:
`load_block_payloads` (height negatif), `load_receipt`
(height/idx/http_status), `txs_at_height`,
`ops_at_height`, `address_history` (tx + receipt +
balance), `check_no_partial_block` (tip query error/
negatif dilaporkan, bukan dianggap genesis).
Satu-satunya `.max(0)` tersisa di state.rs adalah
aritmetika cutoff retention receipt — sah, bukan parse.

## 2. Export snapshot non-epoch fail-closed

Export ditandatangani MAC, jadi row korup tidak boleh
di-clamp jadi snapshot valid: akun (balance/nonce
divalidasi + dikanonikkan, sequence negatif error —
reset 0 = jendela replay di node pengimpor), auth nonce
negatif error (idem), stake (amount validasi;
updated/suspended/jailed height + counter liveness
negatif error — 0 = bypass cooldown/window reset),
unbonding (amount validasi, release_height negatif
error — 0 = langsung cair), governance (amount validasi;
id/vote negatif error). Epoch sudah fail-closed sejak
batch 39. Import tidak berubah.

## 3. Height bind tidak wrap

`height as i64` pada u128 > i64::MAX diam-diam jadi
height NEGATIF — height raksasa dari peer/RPC akan
query/insert row yang salah. Helper `pg_height_i64`
checked dipakai di save/load block payload(s),
`try_get_block`, `insert_block`, `insert_transactions`,
`txs_at_height`, `ops_at_height`: overflow = error.

## 4. Harness TPS lebih jujur (src/bin/tps_bench.rs)

Dua ketidakjujuran harness lama diperbaiki: (a) signing
tx (kerja klien) dulu di dalam loop ter-timer storage —
sekarang semua batch di-pre-sign sebelum timer; (b) loop
finalized sekarang juga `insert_block` +
`save_block_payload` sesuai urutan producer, dan label
output eksplisit: in-process verify+exec+insert+commit,
TANPA BFT voting/network gossip/block-time pacing —
plafon eksekusi+persist, bukan klaim TPS finalized
publik. Section pertama dilabeli ulang apa adanya
(memory, tanpa ambient/commit/block).

Pengukuran release mesin ini (1 run, rayon 4 thread,
5 blok × 1000 tx, 1 sender): memory 15.324 tx/s
(commit rata-rata 0,62 ms/blok), KV/redb 12.928 tx/s
(commit 8,93 ms/blok); verify paralel Ed25519
16,7–40,6 ribu tx/s (varians run besar), hybrid PQ
16.082 tx/s. Angka in-process di atas BUKAN TPS
finalized publik: tanpa BFT, network, block-time,
dan multi-validator; gate multi-machine tetap belum
terbukti.

## Test

Baru 2: konversi row PG korup ditolak (block/tx/height
wrap/wrapper), `try_*` bedakan absen vs ada + wrapper
lama semantik tetap (memory backend; perilaku row korup
PG dicakup unit konversi — tidak ada server PG di
harness ini, sama seperti batch 38/39).

Workspace (`cargo test --workspace --all-targets`):
**739 passed / 0 failed / 13 ignored** (batch 39
melaporkan 735/13; test baru batch ini 2, selisih
sisanya metode hitung antar-run seperti dicatat
batch 39).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI
  remote head batch ini belum teramati saat tulis.
- Postgres root tetap full scan O(state); incremental
  hanya memory/KV (default).
- Wrapper `Option` lama tetap mengaburkan korup vs
  absen bagi pemanggil display non-kritis (sekarang
  fail-closed + log, tapi 404 vs 500 belum terbedakan
  di semua handler RPC); migrasi penuh ratusan pemanggil
  adalah churn tersendiri, bukan keamanan.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider,
  bridge withdraw, GameFi, EVM, testnet publik, audit
  eksternal.
