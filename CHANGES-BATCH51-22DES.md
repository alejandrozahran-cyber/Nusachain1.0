# Batch 51 — Bridge relayer continuity + restart safety (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan (rotasi checkpoint tetap tindakan operator).

- **Kontinuitas multi-header.** Verifier Rust mensyaratkan
  header chain kontinu dari checkpoint (`checkpoint` atau
  `checkpoint+1`, height/prev_hash berurutan, maks 1024 blok
  melewati checkpoint), tetapi relayer lama mengirim satu header
  di height event saja — hanya valid bila event tepat di
  checkpoint+1. Sekarang relayer membangun header untuk **setiap**
  blok `checkpoint+1..event` (blok kosong = empty events root),
  meng-cache-nya, dan mengirim chain penuh per deposit.
  `buildDepositPayload` memvalidasi kontinuitas chain sebelum
  signing. Event diurutkan per `logIndex` agar events_root
  deterministik antar retry. Blok EVM divalidasi (nomor cocok,
  timestamp/stateRoot/receiptsRoot well-formed) — mismatch tidak
  memajukan scan.
- **Checkpoint age jujur.** Scan berhenti di
  `checkpoint+1024`; melewati itu poll error dengan kandidat
  rotasi (height+hash terakhir) untuk operator, bukan melewati
  deposit diam-diam. Rotasi terverifikasi: state lama diterima
  hanya bila hash checkpoint baru cocok dengan header yang sudah
  dibangun relayer di height itu.
- **State persisten atomik.** `nextBlock`, header cache, seen
  event ids, dan nonce disimpan (tmp+fsync+rename, mode 0600)
  setelah tiap height selesai dan tiap event terkirim; restart
  resume, bukan rescan dari `EVM_START_BLOCK` + resubmit.
  Nonce di-reserve+disimpan **sebelum** submit agar crash tidak
  memakai ulang nonce untuk body berbeda. Dry-run tidak pernah
  menulis state (deposit preview tidak boleh ditandai seen).
- **Already-processed = skip idempoten.** Respons
  `already processed (replay rejected)` dari node ditandai seen
  dan dilanjutkan, bukan me-wedge poll loop selamanya.
- **Env cap + fetch timeout.** Semua env integer divalidasi
  rentang (confirmations 0–10.000, poll 250ms–300s, timeout
  1–60s, scan window 1–1024, chain id u32 via parser wallet);
  garbage = error startup, bukan NaN. Fetch EVM + Nusa memakai
  `AbortSignal.timeout`. Kontrak bridge divalidasi alamatnya dan
  wajib non-kosong; checkpoint hash wajib format 0x+64 hex.
  `BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT` baru (default 0).

Tes: `node --test bridge-relayer/test.mjs` **7 passed**
(termasuk kontinuitas 101–103, restart tanpa resubmit,
already-processed skip, env cap, rotasi checkpoint
terverifikasi/ditolak bila palsu). Rust tidak disentuh
(tetap 748/0/13).

Sisa jujur: log tak terparse dari kontrak terdaftar tetap
di-skip dengan warning (events_root committee-attested hanya
atas event yang di-relay; deposit malformed itu sendiri tidak
ter-relay); header cache state file maks ~1024 header;
rotasi checkpoint tetap manual oleh operator di validator +
env relayer.
