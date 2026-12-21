# Batch 26 — Tokenomics Math Jujur, Wallet RPC/Password/Mnemonic, Trading Direction+Receipt, CI Hardening (21 Des 2026)

Menutup rekomendasi batch 26 dari audit internal batch 21:
matematika tokenomics/docs tidak sinkron, README link Google
Search rusak, web wallet default RPC mengklaim endpoint publik
yang tidak live, password keystore minimum 4, create wallet
tanpa mnemonic, trading bot arah BUY/SELL sama + posisi berubah
tanpa receipt, CI tanpa permissions block. Tanpa fee dinamis
(dicoret Zahran), tanpa QRIS/payment, testnet/VPS tetap OFF
(`deploy/vps/` tidak disentuh), `zahran-2-chain` tidak disentuh,
arsitektur tidak berubah. **Berikutnya dalam antrean (setelah
batch ini): migrasi Postgres → embedded KV (RocksDB/ekuivalen)
yang sudah disetujui Zahran 21 Des malam — belum dikerjakan di
batch ini.**

## 1. Tokenomics math sinkron (cap 19M, dev 950k, mineable 18,05M)

Angka kanonis dari kode (`src/core/state.rs`): cap 19.000.000,
dev fund genesis 950.000 **di dalam** cap, block reward
18.050.000 (98% producer 17.689.000 / 2% UBI pool 361.000 —
docs lama 17.688.100/361.900, selisih 900). Reward 50 NUSA,
era halving 190.000 blok.

Koreksi jujur di `TOKENOMICS.md` (+ banner/angka di `MINING.md`,
`MINING_STRATEGY.md`, `UBI_SUSTAINABLE_IMPLEMENTATION.md`,
ringkasan di `README.md`):

- **Era ≠ 6,5 bulan.** 190.000 blok @120 detik (desain) =
  ~264 hari (~8,7 bulan); @12 detik (default minimum konsensus
  kode, batch 22, floor produksi 6 detik) = ~26,4 hari.
  Emisi/hari era 0: 36.000 NUSA @120s vs 360.000 @12s (10×).
  Block time final tetap keputusan Zahran, terikat config-hash,
  harus ditetapkan sebelum genesis.
- **Emisi ≠ ~30 tahun.** Deret geometri tak terbatas mendekati
  19M, tapi dev fund sudah di dalam cap sehingga reward hanya
  bisa mint 18,05M: kumulatif era 0–3 = 17.812.500, sisa
  237.500 = 76.000 blok era 4 (3,125 NUSA). Reward berakhir di
  **height 836.000** (~3,2 tahun @120s / ~116 hari @12s / ~58
  hari @6s) bila dev genesis + block reward satu-satunya mint;
  faucet/genesis allocation (juga cap-counted) mengakhirinya
  lebih cepat. Test Rust baru membuktikan loop emisi persis
  berhenti di 836.000 dan total = cap.
- **UBI defisit jujur.** Klaim lama (akumulasi 5 tahun,
  "equilibrium" 10.000 user) salah hitung dan dicabut. Pajak
  mining era 0 @120s = 720 NUSA/hari = maks **144 orang/hari**
  @5 NUSA; 500 orang sudah defisit −1.780/hari di era 0;
  10.000 orang (50.000/hari) defisit ~49.280/hari. Total pajak
  mining seumur emisi = 361.000 NUSA = 72.200 person-days.
  Setelah cap, pendapatan pool hanya 30% fee tx + 1% fee
  deploy (transfer user, bukan supply baru). Kesimpulan
  terdokumentasi: 5 NUSA/hari = distribusi kecil terbatas
  waktu (ratusan orang selama emisi), bukan UBI massal
  perpetual; lever penutup gap (nominal klaim/batas
  claimant/fee/dana eksternal) keputusan Zahran. Klaim tetap
  fail-closed bila pool tidak cukup.
- Dev fund: akun internal `system:dev-fund` (bukan alamat
  placeholder `0xDEV_FUND_...`); vesting 95.000 + 18×47.500 =
  950.000 hanya **reporting** di `GET /supply`, tidak ada lock
  transfer/multisig. Curl `/balance/...` yang tidak ada diganti
  `/supply` + `/circulating-supply` lokal.
- Burn: split fee kode (70/30/0 sebelum 9,5M minted;
  20/30/50 burn sesudahnya), bukan "future/dynamic fee";
  klaim minimum fee 0,001 dan staking-reward-pool dicabut.
  Contoh profitabilitas fiat dihapus (tidak ada harga/pasar).
- **Kode:** PoW miner halving satu blok lebih awal
  (`block_number / 190_000` membayar 25 di height 190.000);
  kini delegate ke `block_reward_for_height` kanonis +
  konstanta bersama, test boundary 190.000/190.001.

## 2. README link rusak

Semua link `google.com/search?q=<path>` diganti path relatif
repo dan diverifikasi targetnya ada (34 link OK). Curl contoh
di code block dibersihkan dari markdown link.

## 3. Web wallet: RPC default jujur, password ≥12, mnemonic flow

- Default RPC/UBI: `https://rpc.zahran.live` →
  **`http://127.0.0.1:8545`** (node lokal user, sama seperti
  wallet-app/web3-client/explorer), dengan notice eksplisit
  "belum ada RPC publik/mainnet/testnet yang live; isi endpoint
  https node Anda sendiri". Label jaringan awal tidak lagi
  mengklaim `nusa-mainnet-1`. Endpoint tersimpan yang persis
  default lama dimigrasi ke lokal; endpoint pilihan user lain
  dipertahankan.
- **Password keystore baru minimum 12 karakter** (web wallet +
  CLI wallet-app, termasuk re-encrypt saat import/migrate).
  Decrypt keystore/keyfile lama tetap menerima password asli
  yang lebih pendek — tidak ada lockout. Fixture acceptance
  phase 6 diperbarui ke ≥12.
- **Mnemonic warning flow:** create web wallet sebelumnya seed
  acak tanpa recovery phrase sama sekali. Kini generate 24 kata
  BIP39 (password divalidasi dulu), keystore terenkripsi
  disimpan, lalu phrase ditampilkan **sekali** di pane peringatan
  (catat offline, jangan screenshot/kirim, siapa pun yang punya
  phrase mengendalikan dana) dengan checkbox acknowledgment
  sebelum tombol Selesai aktif; phrase dihapus dari DOM saat
  modal ditutup dan tidak pernah disimpan. Recovery phrase yang
  sama (account 0, tanpa passphrase) terbukti menghasilkan
  alamat yang sama di test. CLI sudah punya flow ini sejak
  phase 6, tidak berubah selain password minimum.

## 4. Trading bot: arah benar, posisi hanya setelah receipt

- Posisi = NUSA, harga dalam token quote pool (mis. USDC).
  **BUY kini `token_in=quote, token_out=NUSA`** (sebelumnya BUY
  juga `token_in=NUSA` — menjual NUSA sambil membukukan posisi
  long); **SELL `token_in=NUSA, token_out=quote`**. Pool tanpa
  NUSA ditolak. `execute_trade` mengekspos `token_out`,
  `amount_out` receipt, dan `quoted_amount_out` terpisah.
- Posisi/PnL berubah **hanya setelah receipt**: live wajib
  `token_out` sesuai arah + `amount_out > 0`; posisi BUY tumbuh
  sebesar `amount_out` receipt (bukan request), entry price dari
  biaya aktual, PnL SELL dari proceeds aktual. Receipt live
  tak terkonfirmasi / arah salah → loop **halt**, posisi utuh,
  perlu rekonsiliasi manual. Dry-run tetap simulated fill dari
  quote/target dan ditandai `simulated=true`. Kegagalan
  execute tidak mengubah posisi.

## 5. CI hardening

- `ci.yml`: `permissions: contents: read` top-level,
  `persist-credentials: false` di semua checkout,
  `timeout-minutes: 30` per job.
- `deploy-wallet.yml`: top-level read-only; hanya job deploy
  yang dapat `pages: write` + `id-token: write`.
- Job baru `lint-vuln-nonblocking` (`continue-on-error`, tiap
  step juga): `cargo fmt --check`, `cargo clippy --workspace
  --all-targets -D warnings`, `cargo audit`, `pip-audit`
  l3-ai. **Non-blocking jujur:** tree saat ini tidak fmt-clean
  (1.945 diff fmt terukur lokal, pre-existing) dan temuan
  clippy/audit belum ditriase — job blocking sekarang hanya
  akan merah permanen. Promosikan setelah batch cleanup/triase.
- **Pin action ke SHA: belum dilakukan** — SHA terverifikasi
  untuk tiap action/versi tidak tersedia saat batch ini
  ditulis dan mengarang SHA lebih buruk daripada tag mayor.
  Least-privilege di atas yang diterapkan; pinning antre
  follow-up dengan verifikasi ke repo resmi tiap action.

## Verifikasi

- Rust workspace: **620 passed / 0 failed / 9 ignored**
  (173 lib + 409 bin + 19 zkvm_prove + 10 pq-ffi + 2 pq CLI +
  7 nusa-vm; +1 test boundary halving miner dari batch 25).
  `cargo fmt --check` lokal: 1.945 diff (pre-existing, makanya
  non-blocking). `pip-audit` lokal menemukan vulnerability di
  pin lama l3-ai (anyio 3.7.1, starlette 0.27.0 — upgrade pin
  antre triase, tidak di-upgrade diam-diam di batch ini).
  `cargo audit` tidak terinstall di host ini; job CI
  menginstall + menjalankannya non-blocking. Clippy full
  workspace tidak dijalankan lokal (compile panjang di host
  ini); job CI menjalankannya non-blocking.
- JS: web-wallet 18/18 (termasuk password ≥12 + legacy decrypt
  + mnemonic recovery + RPC lokal/migrasi), wallet-app self-test
  OK (termasuk legacy keyfile pendek), explorer-frontend 10/10,
  bridge-relayer 3/3, web3-client 10 grup, monitoring OK,
  syntax check semua modul CI OK.
- Python: l3-ai 81 tests OK di venv lokal dengan
  `l3-ai/requirements.txt` terinstall (host sistem tetap tanpa
  PyNaCl — pre-existing; CI menginstall requirements),
  termasuk 5 test baru direction/receipt trading;
  `test_pq_defaults.py` + `test_compose_sidecar.py` OK;
  acceptance phase 4/5/6 `py_compile` OK (live tidak dijalankan).
- YAML kedua workflow valid; secret scan diff: 0 temuan nyata
  (hanya fixture test + penghapusan fixture lama).

## Sisa keputusan Zahran

Block time final (12 detik default vs 120 detik desain) sebelum
genesis; nominal/batas claimant UBI + provider verifikasi;
alokasi/vesting dev fund enforcement; pin SHA action CI +
promosi lint/vuln jadi blocking setelah cleanup; GameFi rules;
set oracle produksi ≥3 independen; cover bad debt; bridge
withdraw/vault; EVM vs WASM-only; testnet publik multi-mesin;
external audit. **Antrean berikutnya: migrasi RocksDB.**
