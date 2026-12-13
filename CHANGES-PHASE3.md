# Phase 3 — signed module requests, P2P sync, BFT quorum consensus

12 Desember 2026. Di atas fase 2 `e263eb28`. Scope: autentikasi tanda
tangan per-akun untuk endpoint modul mutasi, P2P beneran antar node,
konsensus quorum menggantikan produser tunggal di mode multi-validator.
Di luar scope: privacy/zkVM nyata (masih stub, tidak diklaim), wallet/
explorer, deploy publik.

## 1. Signed-request auth (`src/core/auth.rs`)

Semua POST mutasi modul (token, nft, marketplace, dex, lending,
stablecoin, bridge kecuali fee/estimate, governance, rollups, gamefi,
wasm, v1/wasm, v1/contract, privacy kecuali verify/read, zkvm kecuali
verify) wajib header envelope Ed25519:

```
x-nusa-signer:    nusa1... (harus == alamat turunan pubkey)
x-nusa-pubkey:    0x<32 byte hex>
x-nusa-nonce:     u64 (sekali pakai per alamat)
x-nusa-timestamp: unix seconds (jendela ±AUTH_WINDOW_SECS, default 300)
x-nusa-signature: 0x<64 byte hex>
```

Tanda tangan atas payload kanonik:
`nusa-signed-request:v1\n{METHOD}\n{path}\n{sha256_hex(body)}\n{nonce}\n{timestamp}`.

Verifikasi di lapisan HTTP (hyper service di depan warp, body mentah
dihash sebelum warp mengonsumsinya): header hilang/timestamp basi/
signature salah/body diubah → 401; signer tidak sama dengan akun yang
didebit/diaksi di body (`actor_for_path`, mis. `from`, `buyer`,
`trader`, `user`, `proposer`, `voter`, `liquidator`) → 403; nonce
replay → 401 (nonce diklaim atomik di tabel Postgres `auth_nonces`,
persisten antar restart). Endpoint tanpa field akun (pool/create,
rebalance, pause, batch, proof, deploy) butuh signer valid mana pun.
Read-only (GET) tetap terbuka; JSON-RPC `/` tetap seperti semula
(tx sudah bertanda tangan, faucet dev-gated); `/v1/control/produce_block`
tetap di belakang `RPC_API_KEY` bila diset.

Helper: `sign_module_request` (bin baru) — env `NUSA_PRIVKEY`,
`NUSA_PATH`, `NUSA_BODY`, `NUSA_NONCE`, `NUSA_TIMESTAMP`; mencetak
header siap pakai + snippet curl.

**Breaking change**: client modul lama tanpa header sekarang ditolak
401. `POST /token/create` menerima field opsional `creator`: supply
awal dikreditkan ke creator (dulu ke alamat nol yang tidak bisa
ditandatangani siapa pun); tanpa `creator` perilaku lama dipertahankan
tapi supply-nya tidak bisa digerakkan lewat RPC bertanda tangan.
Catatan jujur: beberapa endpoint operator-ish (gamefi/player/reward,
bridge/mint, tournament/complete, stablecoin/pause) sekarang butuh
signer valid/terkait, tapi belum ada konsep role operator/admin —
itu pekerjaan berikutnya.

## 2. P2P (`src/consensus/p2p.rs`)

Protokol wire: JSON per baris (newline-delimited) di atas TCP, pesan
`hello/status/tx/proposal/vote/get_blocks/blocks`. Handshake membawa
node id, genesis hash, height/tip, alamat validator; **genesis hash
beda → koneksi ditolak** (`NUSA_GENESIS_HASH` untuk chain privat/test).
Tx pending digosipkan (RPC `nusa_sendRawTx` ikut broadcast), proposal
dan vote digosipkan, node yang tertinggal meminta blok yang hilang
(`get_blocks`) dan menerapkannya setelah validasi: height berurutan,
prev_hash nyambung, hash blok dihitung ulang dari isi, dan (mode
validator) quorum precommit valid. Payload blok penuh (tx mentah +
precommit) disimpan di tabel `block_data` supaya sync bisa mengeksekusi
ulang tx secara deterministik; produser single-node juga menyimpan
payload (precommit kosong). Status: `GET /p2p/status`.

Env: `P2P_LISTEN=127.0.0.1:30301`, `P2P_PEERS=127.0.0.1:30302,...`,
`NODE_ID=<nama>`. Dial ulang otomatis tiap 2 detik bila koneksi putus.

## 3. Konsensus: minimal BFT quorum (`src/consensus/bft.rs`)

Penamaan jujur: ini **bukan TurboBFT** (file Go `turbobft.go` yatim
tidak dipakai). Yang diimplementasikan: proposer round-robin
deterministik per (height, round), **prevote → precommit**, blok
final hanya dengan `ceil(2n/3)` tanda tangan precommit validator
berbeda (3 validator → quorum 2), timeout round
(`CONSENSUS_ROUND_TIMEOUT_MS`, default 3000) = view change ke proposer
berikutnya sehingga chain jalan terus dengan 2 dari 3 validator.
Vote/proposal bertanda tangan Ed25519 dan diverifikasi (anggota set,
pubkey↔alamat, proposer yang ditunjuk). Set validator statis dari env
`VALIDATORS="nusa1...,nusa1..."` + `VALIDATOR_PRIVKEY=<hex32>` untuk
node ini (tanpa key = node sync-only). Mode konsensus aktif bila
`VALIDATORS` non-kosong; produser tunggal dan miner nonaktif di mode
ini. Mode single-node dev (tanpa env) tidak berubah.

Belum ada: staking/slashing, rotasi set validator, locking rules
Tendermint penuh, weighted voting, light client, replikasi state modul
DeFi antar node (yang direplikasi adalah tx native + blok; aksi modul
masih lokal per node — jangan jalankan modul DeFi di multi-node dulu).

## Bukti acceptance (12 Des 2026, sandbox lokal)

`scripts/acceptance_phase3.py` — **21/21 checks PASS** (5 database
Postgres terpisah, tanpa DB bersama):

- Auth: unsigned → 401, signed token/create → 200, replay nonce → 401,
  body diubah → 401, signer salah (Bob menandatangani transfer Alice)
  → 403, signed transfer → 200 dan saldo Bob 2000 DEMO.
- Single-node regresi: tx masuk blok #1, prev_hash = hash genesis.
- 3 validator: tx disubmit ke non-proposer, digosipkan, blok #1 final
  `0x471d2634...` identik di ketiga node, saldo Bob identik
  (10.000.700.000.000.000 unit).
- Validator ke-3 dimatikan: blok #2 final `0x21a19c33...` dengan 2 node
  (view change dari proposer yang mati).
- Validator ke-3 restart: sync blok yang hilang dari peer, tip dan
  saldo sama persis.
- Peer genesis beda: ditolak, tetap height 0, penolakan tercatat di log.

`cargo test`: **101 passed, 0 failed** (27 lib + 74 bin; fase 2 = 70).
`cargo build`: sukses.

Cara jalanin multi-node lokal (3 terminal, DB terpisah per node):

```bash
VALIDATORS="nusa1val1...,nusa1val2...,nusa1val3..." \
VALIDATOR_PRIVKEY=<hex32> NODE_ID=val1 \
P2P_LISTEN=127.0.0.1:30311 P2P_PEERS=127.0.0.1:30312,127.0.0.1:30313 \
GENESIS_ALLOCATIONS="nusa1alice...=10000000000000000" \
DATABASE_URL=postgres://.../nusa1 RPC_PORT=18551 GO_EVENT_URL=off \
./target/debug/nusa-node
```

## Sisa untuk fase 4

Privacy/zkVM nyata, role operator/admin untuk endpoint operator,
replikasi state modul antar node (atau pindahkan aksi modul ke dalam
tx/blok), staking/slashing + rotasi validator, wallet/explorer,
leg non-native DEX/lending, oracle harga, verifikasi validator bridge.
