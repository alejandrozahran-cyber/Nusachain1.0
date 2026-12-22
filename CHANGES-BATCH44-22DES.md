# Batch 44 — Wrap height/sequence sisa + README status (22 Des 2026)

Lanjutan audit wrap batch 42. Tanpa anti-spam fee (dicoret
Founder), tanpa QRIS/VPS/testnet, tanpa menyentuh
zahran-2-chain, tanpa keputusan Founder sepihak. Skema hash
ter-commit & format persist tidak berubah.

## 1. EXECUTION_HEIGHT tidak wrap di atas i64::MAX

Height deterministik eksekusi modul disimpan di `AtomicI64`
dengan cast `h as i64`: height > i64::MAX wrap jadi negatif
dan terbaca "unset", handler jatuh ke `latest_block` —
eksekusi divergen antar validator. Sekarang `AtomicU64` +
flag SET (pola yang sama dengan EXECUTION_TIME), height 0
dan u64::MAX terbaca persis.

## 2. Bind Postgres i64 checked (sequence/receipt/WAL/epoch/height)

Helper `pg_i64` / `pg_next_sequence_i64` menggantikan cast
`as i64` di jalur tulis PG: sequence akun (`sender_seq + 1`
sebelumnya panic/wrap di u64::MAX, wrap negatif di atas
i64::MAX), receipt height/index/http_status, height
validator stake/unstake/slash/release, WAL height/round,
epoch/effective_height. Nilai di luar i64 = error
fail-closed, bukan baris negatif yang dipercaya pembaca.
Sengaja TIDAK diubah: nonce auth (`nonce as i64` adalah
bit-pattern yang terdokumentasi — keunikan replay terjaga
di seluruh range u64) dan `set_sequence` (helper test/dev
pub(crate)).

## 3. README status tidak basi

Notice status: 674 test batch 35 → 744 test batch 44,
ringkasan batch 28–44 (Merkle committed/incremental, COW
sharded, fail-closed reads, checked conversions, env caps).
Klaim TPS jujur (~149 finalized, 50k hanya micro-bench
in-memory) dan gate 1–2 in-process tidak berubah.

## Test

Assert baru di test resolver p2p yang ada (`pg_i64` batas
i64::MAX, sequence exhaustion). Workspace
(`cargo test --workspace --all-targets`):
**744 passed / 0 failed / 13 ignored** (sama dengan
batch 43; tanpa test baru, assert baru saja).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  belum teramati (gh belum auth).
- Postgres: scan entry root tetap O(state); dirty-tracking
  SQL penuh belum (alasan batch 42).
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal,
  Merkle genesis binding.
