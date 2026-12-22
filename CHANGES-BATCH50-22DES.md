# Batch 50 — Sidecar: compose env wajib, PQ jujur, HeaderFetcher fail-closed (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh (nama modul Go lama di import
path tidak diubah), keputusan Founder tidak diputuskan.

- **Compose sidecar bisa benar-benar mencapai node.**
  `nusa-go-sidecar` sebelumnya tanpa `RUST_RPC_URL` (default
  bawaannya `127.0.0.1:8545` = dirinya sendiri di container) dan
  tanpa `RPC_API_KEY` (consensus loop `produce_block` +
  mempool fetch ditolak node). Sekarang:
  `RUST_RPC_URL=http://nusa-node:8545`, `RPC_API_KEY` wajib
  (`:?`), `GO_EVENT_TOKEN` wajib (`:?`) di **kedua** sisi
  (nusa-node + sidecar; sebelumnya opsional kosong = ingestion
  tanpa auth di jaringan compose), `depends_on: nusa-node`.
  `.env.example` diperbarui: token wajib di compose.
- **Endpoint PQ Go jujur.** `/v1/crypto/schemes` mengklaim
  Dilithium2 terimplementasi + default, padahal Go sidecar tidak
  punya skema tanda tangan PQ apa pun (Ed25519 + Kyber512 KEM
  saja; Dilithium2 ada di sisi Rust, hybrid tx v2, off default).
  Sekarang `schemes=[]`, `default=null`, Dilithium2 masuk
  `not_implemented`, plus field `implemented`/`note` yang jujur.
- **HeaderFetcher tidak lagi mengarang header.** Fetcher lama
  mengisi semua height di `(from,to]` dengan hash blok terakhir.
  EventStore kini menyimpan event blok nyata per height
  (bounded 10.000, evict di luar window); fetcher error bila ada
  height yang belum teramati / range melebihi window. `FastSync`
  juga fail-closed: jumlah header harus tepat satu per height
  dan non-kosong sebelum `SyncedBlock` maju.
- **Body/timeout/idempotency/log locking:**
  - Body ingestion (block/tx/mempool submit) dibatasi 1 MiB
    (`MaxBytesReader`), trailing JSON ditolak.
  - Server: `ReadTimeout`/`WriteTimeout` 15s, `IdleTimeout`
    60s, `MaxHeaderBytes` 16 KiB (sebelumnya hanya
    ReadHeaderTimeout).
  - Idempotency: key di-claim **setelah** body valid (percobaan
    malformed tidak membakar key sehingga retry terkoreksi
    terlihat deduped-sukses), di-scope per endpoint, panjang key
    maks 128, store maks 10.000 key (penuh = 429, bukan tumbuh
    tanpa batas).
  - `appendLog` memakai mutex khusus (RLock lama membiarkan
    append konkuren menginterleave baris JSON parsial).
  - `fetchRustMempool` mengirim `x-api-key`, cek status HTTP,
    decode dibatasi 64 KiB.
  - `GO_BLOCK_INTERVAL_MS` di-clamp [50, 60.000] ms (0/negatif
    mem-panic `time.NewTicker`).

Tes: `go test ./...` di l1-core **9 paket ok, 0 fail**
(termasuk tes baru PQ jujur, idempotency claim-after-validate,
body cap, FastSync short/empty header). Compose YAML terparse;
`docker compose config` tidak dijalankan (docker tidak ada di
mesin ini). Rust tidak disentuh (tetap 748/0/13).

Sisa jujur: header store in-memory — restart sidecar kehilangan
window header dan FastSync fail-closed sampai event baru masuk
(disengaja, bukan mengarang); operator compose lama wajib
mengisi `GO_EVENT_TOKEN` di `.env` atau stack tidak start.
