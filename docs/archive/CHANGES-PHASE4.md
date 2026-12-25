# Phase 4 — replicated module state, working wallet and explorer

12 Desember 2026. Di atas fase 3 `ff5406c6`. Scope: state modul
DeFi/token direplikasi antar validator, wallet yang benar-benar bisa
dipakai terhadap RPC node, explorer backend+frontend yang menampilkan
data chain asli. Di luar scope: privacy/zkVM nyata (masih stub, tidak
diklaim), staking/slashing, deploy publik.

## 1. Replikasi state modul (`src/core/module_log.rs`)

Aksi modul bertanda tangan (fase 3) pada path tereplikasi tidak lagi
dieksekusi lokal saja. Aksi menjadi entri log `ModuleOp`
(path+query+body+envelope tanda tangan, id = sha256 domain-separated):

- Admission di node mana pun: verifikasi tanda tangan/actor/jendela
  ±300 detik + nonce belum diklaim, lalu op diantrekan dan digosipkan
  (`P2pMessage::ModuleOp`). Request HTTP menunggu receipt final
  (`MODULE_OP_WAIT_SECS`, default 20; timeout → 202 +
  `GET /module/op/<id>`). Body respons JSON handler seperti semula,
  ditambah header `x-nusa-module-op-id` / `x-nusa-block-height`.
- Proposer memasukkan op pending ke blok (tx native dulu, lalu op
  dalam urutan blok). Hash blok mengikat id op; tanda tangan proposal
  v2 mengikat id op + `module_state_hash_prev`. Voter menolak proposal
  dengan tanda tangan/actor op tidak valid, duplikat (signer,nonce)
  dalam satu proposal, timestamp op terlalu jauh dari proposal, atau
  prev-state-hash tidak cocok.
- Eksekusi saat finalisasi/sync di **setiap** node, urutan sama:
  verifikasi ulang tanda tangan+actor **tanpa** jendela timestamp
  (entri final tetap bisa dieksekusi saat node rejoin belakangan),
  klaim nonce di `auth_nonces` secara deterministik (replay/duplikat
  = receipt gagal, handler tidak dijalankan — tidak double-execute),
  dispatch ke handler warp lokal via loopback + secret internal
  per-proses. Handler gagal = receipt gagal, blok tetap final, nonce
  terpakai (retry pakai nonce baru).
- Mode single-node memakai jalur log yang sama (aksi modul membuat
  blok). Mode mining jatuh ke eksekusi lokal fase 3 (miner tidak
  memasukkan op; terdokumentasi, tidak tereplikasi).
- Query string sekarang bagian payload bertanda tangan (`path?query`).

Tereplikasi generik: token, nft, marketplace, dex, lending,
stablecoin, bridge, governance, rollups, gamefi.
**Tidak tereplikasi** (auth+eksekusi lokal fase 3 saja): wasm,
v1/wasm, v1/contract, privacy, zkvm — state-nya tidak ada di snapshot
`module_state` (tabel terpisah / in-memory / stub), mereplikasi
request-nya tidak akan mereplikasi state-nya.

### Module state hash

`WorldState::module_state_hash()`: JSON kanonik (key terurut, float
per bit) atas snapshot `module_state` persisten + proposal/vote
governance + akun (balance/nonce/sequence), sha256
`nusa-module-state:v1`. Diekspos di `GET /module/state-hash`,
`/p2p/status.module_state_hash`, dan payload blok
(`module_state_hash_prev` terikat proposal, `module_state_hash`
pasca-eksekusi dihitung lokal; sync membandingkan dan mencatat
divergensi). Snapshot dipersist saat boot supaya node tanpa baris
snapshot menghasilkan hash identik. Perubahan akun lokal (faucet)
mengubah hash — memang disengaja, itu divergensi.

### Determinisme

Jam eksekusi dipin ke timestamp blok (`deterministic_now_secs`):
timestamp/cooldown bridge, stablecoin, rollups, gamefi, dan
created/ends/executed governance (dulu `NOW()` DB). Id NFT
marketplace `nft_{collection}_{seq}` (dulu wall-clock). Jumlah float
lending diurutkan per aset. Parameter handler dari env
(`NUSA_PRICE_USD`, `GOVERNANCE_*`) harus sama di semua validator,
kalau tidak prev-hash check menolak proposal — alarm yang disengaja.

## 2. Wallet (`wallet-app/`)

CLI Node.js ≥18 **zero dependency** (`nusa-wallet.mjs` + `lib.mjs`):
Ed25519 dari `node:crypto`, BLAKE3 + bech32 pure-JS (terverifikasi
byte-identical vs Rust: seed yang sama → alamat, pubkey, dan raw tx
hex sama dengan `gen_nusa_tx`; `node wallet-app/test.mjs` lolos).
Perintah: create, import, address, balance, faucet, send (`--wait`,
sequence otomatis), token-create (creator=signer), token-transfer,
token-balance, module (POST bertanda tangan generik), tx, latest.
Private key hanya lokal (keyfile plaintext mode 0600 — belum ada
enkripsi/mnemonic/HD, jujur dicatat), tidak pernah dikirim ke server.
Wallet Dart lama ditinggalkan di tree, superseded (60 issue analyze,
`send()` tidak pernah broadcast). Detail: `wallet-app/README.md`.

## 3. Explorer (`explorer-backend/`, `explorer-frontend/`)

Backend Go stdlib-only, **stateless RPC proxy + cache in-memory**
(desain jujur; indexer lama tidak pernah mengambil blok, DB/password
hardcoded salah, handler stub). `go.mod` ditambah, tanpa dependensi
eksternal (tidak ada `go.sum`). API: `GET /health`, `/api/status`,
`/api/blocks?limit=N`, `/api/blocks/{height}`, `/api/tx/{hash}`,
`/api/address/{addr}`; CORS; 404/400/502 semantik benar. Env:
`EXPLORER_RPC_URL` (default `http://127.0.0.1:8545`),
`EXPLORER_LISTEN` (default `127.0.0.1:8090`), `EXPLORER_STATIC_DIR`
opsional. Frontend satu file statis `index.html` tanpa
framework/build/aset eksternal; klaim Next.js palsu di
`explorer-backend/package.json` diganti keterangan jujur. RPC node
hanya mengekspos header blok — tidak ada daftar tx per blok / riwayat
alamat, dan itu tidak dipalsukan.

Cara jalanin:

```bash
cd wallet-app && node test.mjs
node nusa-wallet.mjs create --out /tmp/alice.json
node nusa-wallet.mjs faucet --keyfile /tmp/alice.json
node nusa-wallet.mjs send --keyfile /tmp/alice.json --to nusa1... --amount 500000 --wait

cd ../explorer-backend && go build -o /tmp/nusa-explorer-backend . && /tmp/nusa-explorer-backend
cd ../explorer-frontend && python3 -m http.server 8091 --bind 127.0.0.1
# buka http://127.0.0.1:8091/?api=http://127.0.0.1:8090
```

## Bukti acceptance (12 Des 2026, sandbox lokal)

- `scripts/acceptance_phase4.py` — **41/41 PASS**: 18 op modul
  (token/DEX/marketplace/governance + lending/stablecoin/bridge/
  rollups/gamefi) disubmit ke validator berbeda → height, hash blok,
  module state hash, dan saldo identik di 3 node (height 18, state
  hash `0xe31a2659…` pada run pertama; hash berubah per run karena
  timestamp blok, kesamaan antar node yang diasertakan). Op gagal
  final di height 19 dengan hash identik; unsigned → 401; replay ke
  node non-origin → 401 tanpa double-execute; val3 dimatikan → op
  20–21 final 2-dari-3 → restart → replay-sync ke height 21, hash
  blok + state hash + saldo identik, Bob 2500 DEMO.
- Regresi fase 3: `scripts/acceptance_phase3.py` **21/21 PASS**
  (ekspektasi single-node diperbarui: op modul sekarang membuat blok,
  tx native mendarat di blok 3).
- Wallet+explorer terintegrasi melawan binary fase 4: faucet
  10.000.000 → send 500.000 (fee 1000) blok 1, saldo 9.499.000 /
  500.000; token-create + transfer 3000/2000; unsigned → 401;
  explorer tip height 3 hash sama persis dengan
  `nusa_getLatestBlock` node ("TIP MATCH OK").
- `cargo test`: **119 passed, 0 failed** (36 lib + 83 bin; fase 3 =
  101). `cargo build` sukses. `go vet` + `go test` explorer-backend
  lolos; `node wallet-app/test.mjs` lolos.

## Sisa jujur untuk fase 5

- Post-state hash belum divote sebelum eksekusi (tidak ada
  speculative execution/rollback); voter memvote daftar op + prev
  hash, divergensi terdeteksi saat apply/status, bukan dicegah.
- Apply blok tidak atomik: crash di tengah apply bisa meninggalkan
  efek modul tanpa baris blok (reapply dedupe via klaim nonce) atau
  sebaliknya di produser single-node (op hilang, resubmit nonce baru).
- Op pending + receipt in-memory saja; op yang diterima node yang
  mati sebelum gossip hilang (client 202/resubmit).
- Jam deterministik process-global selama dispatch; rarity lootbox
  dari timestamp blok = bisa diprediksi.
- Belum ada role operator/admin; privacy/zkVM masih stub;
  staking/slashing/rotasi validator belum ada; oracle harga,
  verifikasi validator bridge, leg non-native DEX/lending belum.
- Wallet: keyfile plaintext, Ed25519 v1 saja (tanpa PQ), fee flat.
  Explorer: tanpa daftar tx per blok / riwayat alamat (butuh RPC
  node baru atau indexer beneran).
