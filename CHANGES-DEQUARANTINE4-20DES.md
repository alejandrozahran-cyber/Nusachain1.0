# De-karantina batch 4 — optimizer jujur + L3 trading bot loop (20 Des 2026)

Arahan Zahran: semua terimplementasi dan terintegrasi, tidak ada kode
tidak terpakai. Batch ini menutup item archive terakhir dan gap L3
trading bot (audit: tidak ada loop, tidak ter-deploy).

## 1. `archive/scripts/` → `scripts/executor_optimizer.py`

Generator lama (`implement-aggressive-cache.sh`, `optimize-aggressive.sh`,
`optimize-ultimate.sh`) menulis kode executor palsu ke `src/core/`.
Ditulis ulang sebagai alat analisis jujur:

- Menjalankan benchmark in-memory nyata
  (`examples/benchmark_comparison.rs`) pada set tx bertanda tangan
  identik, atau mem-parse output tersimpan (`--from-output`).
- Memverifikasi ekuivalensi: semua variant harus sepakat soal jumlah
  sukses/gagal; bila tidak, tidak ada rekomendasi (exit 2).
- Merekomendasikan variant tercepat hanya bila marginnya di atas
  ambang (default 5%) terhadap baseline sequential; selain itu tetap
  sequential.
- Label metodologi eksplisit: in-memory execution, BUKAN finalized
  network TPS (itu `scripts/benchmark_tps.py`).
- Tiga nama script lama sekarang mendelegasikan ke optimizer ini.
- Tes: `scripts/test_executor_optimizer.py` (parse, ekuivalensi,
  margin, divergensi memblokir rekomendasi).

`ubi-server.service` tidak dihidupkan: modul UBI Go sudah ter-wire ke
sidecar l1-core (batch 3), tidak ada binary terpisah.

Archive kini kosong dari item kode di tree lokal kanonis. Salinan lama
item yang sudah hidup lagi masih ada di remote karena snapshot push
tidak bisa menghapus path; penghapusan fisik menunggu git push biasa.

## 2. L3 trading bot loop (`l3-ai/src/trading_bot.py`)

`TradingLoop` polling di atas `AITradingBot` yang sudah ada:

- Polling snapshot pasar L1 via `nusa_client` (DEX pool, oracle,
  rollup state), sinyal dari analisis SMA yang sudah ada.
- **Dry-run default, fail-closed**: submit live butuh
  `TRADING_LIVE_ENABLED=true` DAN client live (`DRY_RUN=false` +
  private key eksplisit). Selain itu loop memaksa `dry_run=True`,
  dan dry-run client/execute_trade bersifat monoton.
- **Kill switch** `TRADING_KILL_SWITCH=true` dicek tiap iterasi,
  berhenti sebelum fetch apa pun.
- **Batas keras**: posisi terbuka maksimum
  (`TRADING_MAX_POSITION`), rugi harian maksimum realized+unrealized
  (`TRADING_MAX_DAILY_LOSS`), di atas batas per-trade dan volume
  harian bot yang sudah ada.
- Logging terstruktur JSON per iterasi; error RPC transien tidak
  membunuh loop.
- Mode jalan `TRADING_BOT_MODE=api|loop|both`; compose service
  `nusa-trading-bot` di profile `trading` (tidak start di stack
  default), dry-run default, healthcheck ke `/health` yang kini
  melaporkan status loop.
- Tes `l3-ai/tests/test_trading_loop.py` dengan client mock (tanpa
  jaringan): dry-run tidak pernah submit live, live butuh env+client,
  penolakan max position, kill switch, halt max daily loss, sell
  merealisasi PnL, batas iterasi.

## Verifikasi

- `cargo test --workspace --locked`: **382 lulus, 0 gagal, 7 ignored**
  (lib 101, node bin 247, zkvm_prove 17, pq-ffi 10, nusa-vm 7) — sama
  baseline batch 3, tidak ada regresi Rust.
- Python l3-ai: **16 tes lulus** (9 security lama + 7 trading loop
  baru), client mock, tanpa jaringan.
- Optimizer: 6 tes unit lulus; run nyata `--tx-count 500` (debug,
  in-memory, bukan TPS finalized): sequential 332.811 tx/s, batched
  194.007 tx/s, ekuivalensi hasil terbukti, rekomendasi tetap
  sequential.
- `docker-compose.yml` ter-parse; service `nusa-trading-bot` hanya di
  profile `trading`. Stack hidup belum terverifikasi (Docker tidak ada
  di VM ini).
- Scan rahasia diff bersih.
