# Wave 1 — klaim jujur, fix permukaan, frontend jujur, karantina (20 Des 2026)

Wave pertama program "integrasi semua, implementasi semua" dari audit
20 Desember 2026 (82 butir). Wave ini hanya batch aman tanpa keputusan
terbuka; sisanya di `ROADMAP-IMPLEMENTASI-20DES.md`. Tokenomics tidak
diubah; nilai hard cap belum diputuskan dan tidak ditegakkan di wave
ini. Testnet tetap OFF, tidak ada deploy/mainnet/DNS.

## 1. Klaim dibersihkan

- README: TPS finalized terukur (~149 3-validator native, ~106 module,
  ~471 single-node module); ~50K dilabeli in-memory micro-benchmark,
  bukan throughput produksi. Label production-hardened/mainnet dicabut
  (single-node, seed/validator placeholder, RPC publik belum live,
  belum audit eksternal). Bridge = committee-attested (bukan light
  client trustless; seed di satu host, satu arah). PQ: Dilithium2 tx v2
  + signed module request saja, default OFF, bukan end-to-end. Fence
  markdown literal dibuang. Test count 351+. Agents: watchdog saja yang
  ter-deploy. Feature matrix Implemented/Partial/Gated OFF.
- TOKENOMICS.md: status note — cap belum diputuskan/ditegakkan di semua
  jalur mint, alamat dev fund placeholder, tanpa multisig/vesting lock,
  WorldID/Gitcoin belum terintegrasi. Angka tidak diubah.
- Banner superseded 20 Des 2026: AUDIT_REPORT.md,
  TEST_RESULTS_100_PERCENT.txt, MINING.md, ARCHITECTURE.txt,
  README_PARALLEL.md, PARALLEL_EXECUTION_REPORT.md,
  ROOT_CAUSE_ANALYSIS.md, ULTIMATE_OPTIMIZATION_GUIDE.md,
  UBI_SUSTAINABLE_IMPLEMENTATION.md, MINING_STRATEGY.md,
  docs/TPS_OPTIMIZATION.md, docs/WHITEPAPER.md; banner lama
  PROJECT_COMPLETE.md/INTEGRATION_STATUS.md/docs/API.md diperkuat.
- .env.example: legacy privacy stub 501 vs shielded gated OFF akurat;
  komentar bridge committee-attested.
- Startup banner: tidak lagi mengklaim "AES-256 ready" (XOR demo) atau
  UBI Go service fiktif; route UBI nyata yang dicetak.

## 2. Permukaan Rust diperbaiki (+ tes)

- `GET /rollups/stats` tidak lagi ter-shadow `/rollups/{id}`.
- `POST /governance/cancel/{id}` ter-wire: signed request, actor
  binding proposer-only, refund escrow claim-then-refund. Tes escrow
  Postgres tertulis (`pg_governance_cancel_refunds_escrow_proposer_only`)
  tapi `#[ignore]` — belum ada Postgres di environment ini; jalankan
  dengan `NUSA_TEST_DATABASE_URL=postgres://… cargo test
  pg_governance_cancel -- --ignored`.
- Auth fail-closed: `POST /v1/control/produce_block` dan
  `GET /state/snapshot/export` wajib `x-api-key` == `RPC_API_KEY`;
  key tidak diset = 401 untuk semua. Loop Go dan curl validator-kit
  diperbarui mengirim header — operator wajib menyamakan `RPC_API_KEY`
  di proses Go + Rust. Snapshot import tidak diubah (gerbang kuorum).
- `GET /v1/crypto/schemes`: hanya Dilithium2 yang diklaim nyata; 11
  skema lain `not_implemented` (termasuk handler Go duplikat).
- GameFi achievement TIDAK di-wire: tidak ada kriteria unlock/sumber
  reward; butuh keputusan Zahran (roadmap 2.17). Tidak dikarang.

## 3. Frontend jujur (+ tes)

- Explorer: proposer tidak lagi dikarang dari validator set; label
  fallback/status/reward karangan lain diganti tidak-diketahui atau
  dilabeli "(terjadwal)". Tes explorer 10/10.
- Web wallet: chain-id diverifikasi ke node (`eth_chainId`) saat
  connect/refresh dan sebelum setiap kirim; chain tak dikenal/tak
  terbaca memblokir pengiriman. Node testnet dikenal diadopsi untuk
  signing dengan banner peringatan eksplisit. Error saldo ditampilkan
  sebagai tidak diketahui (`—`), bukan 0. Tes wallet 9/9.
- Proof UBI palsu dicabut: tidak ada lagi `proof_id = alamat sendiri`;
  jalur klaim dinonaktifkan jujur sampai verifikasi eksternal/operator
  ada (roadmap 2.4).

## 4. Karantina ke `archive/` (git mv, riwayat ikut)

Detail per item + syarat menghidupkan lagi: `archive/README.md`.
Tidak ada yang dihapus; tidak ada referensi produksi ke `archive/`;
workspace `exclude = ["archive"]`, `.dockerignore` mengecualikan
`archive/`.

- `kms/` (mnemonic deterministik berbahaya; `//go:build ignore` +
  header do-not-use), `pq-ffi/`, `monitoring/`, `web3-client/`.
- Executor fake `executor_batched/fast/mega/extreme`, `state_batched`
  (saldo karangan 1.000.000), `redis_state` (HashMap), `gpu_verify`
  (rayon CPU) — terbukti tidak ada jalur produksi yang memanggilnya;
  executor/state nyata tidak disentuh.
- Benchmark teoretis `src/core/benchmark.rs` + 3 examples;
  `scripts/benchmark_tps.py` (finalized TPS nyata) dipertahankan.
- 16 package Go `l1-core/pkg/*` orphan (termasuk UBI Go) →
  `archive/l1-core-pkg/`; yang ter-wire (`pkg/mempool`, `pkg/crypto`
  via `cmd/nusa`) dipertahankan.
- Script regenerasi executor fake + `scripts/ubi-server.service`
  (binary tanpa source) ikut dikarantina agar karantina tidak batal.

## Verifikasi

- `cargo test --workspace --locked`: **346 passed, 0 failed,
  7 ignored** (lib 88/3, node bin 234/4, zkvm_prove 17, nusa-vm 7).
  Baseline 351 → −10 tes yang hidup di file terkarantina (dihitung di
  lib+bin) +5 tes baru Wave 1; +1 ignored tes PG governance cancel.
- JS: explorer 10/10, web-wallet 9/9.
- Secret scan diff Wave 1: bersih (tanpa private key/token/data
  personal).
- Belum terverifikasi: boot HTTP + Postgres, tes escrow PG di atas,
  `go build` l1-core (tidak ada toolchain Go di VM ini), perilaku
  frontend terhadap node hidup. Semua tercatat di roadmap.

## Tersisa

Wave 2 (core) dan Wave 3 (arsitektur/jaringan) di
`ROADMAP-IMPLEMENTASI-20DES.md`, termasuk keputusan yang menunggu
Zahran: nilai hard cap, miner PoW, dev fund/vesting, provider UBI,
arah bridge, GameFi achievement, EVM vs WASM-only, testnet publik,
audit eksternal.

Catatan push: connector GitHub yang tersedia hanya bisa snapshot
tambah/ubah file, tidak bisa menghapus path. Karena itu path lama hasil
karantina di remote ditimpa stub tombstone non-fungsional (tidak bisa
dipakai/dijalankan) dalam commit snapshot yang sama; penghapusan fisik
stub tersebut menunggu push git biasa berikutnya. Tree lokal kanonis
sudah bersih tanpa stub.
