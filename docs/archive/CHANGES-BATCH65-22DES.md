# Batch 65 — Escrow-vs-ledger DEX/marketplace + sinkron docs + observasi CI (22 Des 2026)

Batch penutup putaran 60–65 untuk evaluasi Founder. Tanpa
anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan sepihak. Ini menutup sisa batch 59/64:
escrow-vs-ledger DEX/marketplace di titik restore.

## Inventaris jalur restore (justifikasi penempatan cek)

Semua jalur restore produksi memanggil `restore()` publik
yang sama, dengan urutan yang sama seperti batch 64:

- Boot `load_module_states`: token registry direstore
  pertama, lalu marketplace, dex, lending, stablecoin,
  bridge, oracle — saldo akun native sudah final dari DB.
- Rollback spekulatif/savepoint
  `restore_module_states_from_snapshots`: urutan sama
  (token pertama), saldo akun sudah ter-rollback dan cache
  akun diinvalidasi.
- State-sync import: masuk lewat hook rollback yang sama
  setelah akun + module_state terimpor sebagai satu
  kesatuan.

Tidak ada jalur internal DEX/marketplace dengan urutan
restore berbeda (tidak ada revert ala flash-loan lending),
jadi cek ditaruh langsung di `restore()` publik kedua
modul, sebelum state live disentuh — tanpa pemisahan
`restore_inner`. Snapshot fantom ditolak fail-closed,
state live utuh, snapshot valid tetap restore.

## DEX (`src/rpc/dex.rs`)

- Kewajiban escrow per pool = reserve per leg. Turunannya:
  add_liquidity/swap mendebit leg penuh ke escrow per-pool
  `system:dex:{pool_id}` sebelum reserve bergerak;
  remove_liquidity/swap membayar dari escrow sebelum
  reserve bergerak. Locked MINIMUM_LIQUIDITY (posisi
  `system:dex:burn`) dan semua posisi LP adalah klaim
  ATAS reserve, bukan kewajiban di luar reserve — jadi
  tidak ditambahkan lagi (itu akan double-count).
- Cek persis tanpa toleransi rounding: setiap leg live
  bergerak sebesar delta reserve yang eksak, jadi
  `saldo escrow >= reserve` berlaku eksak per leg (native
  via WorldState, token via TokenRegistry). Transfer
  nyasar masuk escrow hanya menaikkan saldo, arah aman.
- Reserve nol tidak menuntut token ada (pool bootstrap
  kosong sebelum token dibuat tetap restore); reserve
  nonzero di token yang tidak dikenal = fantom, ditolak.
- Pasangan alias satu aset (`TOK` vs `0xTOKEN_TOK`)
  ditolak via `base_symbol` (persis penolakan
  `create_pool`): tanpa ini satu saldo escrow bisa
  dihitung dua kali melawan dua reserve.

## Marketplace (`src/rpc/marketplace.rs`)

- Kewajiban escrow = jumlah `current_bid` auction AKTIF
  yang punya highest bidder, harus `<=` saldo
  `system:marketplace:escrow`. Turunannya: `place_bid`
  meng-escrow bid penuh lalu merefund bidder lama, jadi
  escrow memegang tepat jumlah itu; eksak, tanpa rounding.
- Listing tidak meng-escrow apa pun (buyer membayar saat
  buy), dan royalty + fee dipotong dari winning bid saat
  settlement — bukan kewajiban di atas bid. Auction
  non-aktif adalah histori settled/cancelled, tanpa
  kewajiban. Snapshot listing-only tetap restore dengan
  escrow kosong (terbukti di tes).
- Auction aktif dengan `starting_bid == 0` ditolak
  (`create_auction` mewajibkan > 0; snapshot nol-start
  dengan bidder akan settle NFT seharga 0).

Dua tes lama disesuaikan seperti pola batch 64: round-trip
DEX dan fee-tier global pools kini restore terhadap ledger
yang sama (state + token registry yang sama), karena
restore ke registry segar tanpa saldo escrow token persis
skenario fantom yang sekarang ditolak.

## Sinkron angka docs

- README status notice: 744 tes batch 44 → **777 passed /
  0 failed / 15 ignored batch 65**, ringkasan batch 45–65
  ditambahkan, klaim jujur ditegaskan di tempat yang sama:
  gate 1–2 in-process saja, testnet publik OFF, belum
  audit eksternal, TPS finalized terukur ~149 (bukan 50k
  micro-benchmark), Postgres live multi-node dan Docker
  build/up live belum terverifikasi di host deployment.
  README tidak ditulis ulang jadi etalase — hanya akurasi
  angka/status.
- CHANGELOG: entri batch 63, 64, 65 dan ringkasan batch
  47–60 ditambahkan (sebelumnya berhenti di 46 + entri
  61–62), dengan angka tes final dan status jujur yang
  sama.
- Grep docs lain: satu-satunya angka tes usang yang
  menyesatkan adalah README di atas. Dokumen lama lain
  (INTEGRATION_STATUS, PROJECT_COMPLETE,
  TEST_RESULTS_100_PERCENT, AUDIT_REPORT, MINING*) sudah
  ber-banner SUPERSEDED dan menunjuk ke README — tidak
  diubah.

## CI remote teramati (publik, tanpa auth)

Diamati 22 Des 2026 ~13:00–13:09 WIB lewat halaman Actions
publik repo (gh tidak auth, MCP tanpa Actions):

- Run terbaru `50985907683`, commit `f589072` (batch 64),
  main: **in progress** saat diamati. Job yang sudah
  terdaftar di halaman run: compose-static, Go
  l1-core/explorer-backend/kms, Python l3-ai, JS, docker
  build explorer/l1-core/l3-ai, Rust workspace, dan
  boot-test Postgres (anotasi yang terbaca hanya warning
  Node 20; lint non-blocking exit 1/101, memang
  continue-on-error). Docker build nusa-node belum muncul
  di halaman teks dan run masih in progress pada
  pengamatan terakhir. **Tidak diklaim hijau.**
- Run sebelumnya `50981258621`, commit `9828bbe`
  (batch 63): selesai dalam 19m34s, semua job terdaftar
  termasuk Rust workspace, boot-test Postgres, docker
  build nusa-node; anotasi yang terbaca hanya lint
  non-blocking gagal + warning deprecasi Node 20.
  Kesimpulan per-job (ikon sukses/gagal) tidak terbaca
  dari ekstraksi teks halaman publik, jadi status hijau
  run ini juga tidak diklaim dari observasi ini saja.
- Run batch 65 sendiri baru bisa diamati setelah push
  batch ini.

## Tes

Baru:

- `batch65_restore_rejects_phantom_escrow_reserves`
  (reserve native fantom, reserve token fantom, reserve
  token tak dikenal, pasangan alias, restore ke registry
  segar ditolak; state utuh; snapshot valid restore +
  remove liquidity penuh setelahnya)
- `batch65_restore_rejects_phantom_escrow_bids`
  (bid fantom di atas escrow, auction nol-start, snapshot
  valid melawan escrow terkuras ditolak; state utuh;
  escrow terisi lagi → restore + settlement auction;
  listing-only tanpa kewajiban escrow)

`cargo test --workspace --locked`: **777 passed / 0
failed / 15 ignored** (775 batch 64 + 2 baru).
`scripts/verify_compose_static.py`: OK (5 warning lama
yang dikenal: node root, bind dir runtime-created ×2,
Grafana tanpa healthcheck, nginx orphan; live Docker
build/up tidak tercakup verifier).

## Sisa teknis jujur setelah putaran 60–65 (untuk evaluasi Founder)

Belum terverifikasi live (butuh mesin/host, bukan kode):

1. Postgres live: tes PG batch 60 (trigger dirty-tracking,
   root incremental) masih ignored tanpa scratch Postgres;
   sintaks SQL baru terbukti saat tes itu jalan. Advisory
   lock lintas proses untuk dua proses pemilik DB yang
   sama-sama aktif belum dibangun.
2. Docker live: build image dengan pin/user/.dockerignore
   baru, interpolasi `docker compose config`, dan
   `docker compose up` smoke (healthcheck, wiring
   explorer/sidecar/L3, Grafana/Prometheus) belum pernah
   jalan; CI hanya membuktikan build. Node container
   masih root (migrasi ownership bind-volume), Grafana
   tanpa healthcheck, `docker/nginx/nginx.conf` orphan.
3. CI remote: run batch 64 in progress saat diamati, run
   batch 65 belum ada sebelum push ini; kesimpulan
   per-job tidak terbaca dari halaman publik teks.
4. Websocket explorer belum diuji di browser/proxy asli;
   fallback long-poll menutup proxy yang tidak meneruskan
   upgrade, belum terverifikasi di deployment nyata.

Restore/audit yang masih terbuka:

5. GameFi/oracle/privacy/private-contract/wasm registry
   belum diaudit sedalam modul escrow (privacy punya
   validasi restore sendiri, belum diverifikasi ulang).
   GameFi dapat invariant key/id batch 56, tapi
   escrow-vs-ledger GameFi (staking principal/reward,
   prize pool, mint/upgrade escrow terkunci) belum dicek
   di restore.
6. Restore modul tunggal ke ledger yang tidak cocok kini
   ditolak di semua modul escrow (disengaja fail-closed);
   pemulihan parsial harus memulihkan modul + akun sebagai
   satu kesatuan. Snapshot lama yang fantom (mis. mint
   WNUSA bookkeeping-only, reserve DEX pra-phase-5 yang
   tak berbacking, proof tersimpan di atas cap) ditolak
   dan butuh perbaikan snapshot manual operator.
7. Retensi histori rollup default OFF (simpan selamanya);
   nilai produksi + arsip sebelum prune adalah keputusan
   operator. Storage live L2 per-tx tetap tumbuh dan masuk
   state root. Cap bytes retensi tidak diimplementasikan.

Keputusan Founder yang tetap terbuka (tidak diputuskan
di putaran ini): block time/min stake final,
alokasi/vesting/multisig, miner PoW dipertahankan/dimatikan,
provider UBI, bridge withdraw, aturan GameFi, EVM vs
WASM-only, otoritas mint/burn fungible, model auth endpoint
publik explorer, nilai `NUSA_UPGRADE_ADMIN_PUBKEY`
kanonis, testnet publik, audit eksternal, validator
independen. Gate 1–2 tetap in-process saja; mainnet hanya
setelah gate, testnet publik stabil, audit eksternal, dan
validator independen. TPS finalized terukur ~149.
