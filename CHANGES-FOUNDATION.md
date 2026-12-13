# Foundation fix — 12 Desember 2026

Perbaikan fondasi chain hasil audit `zahran-2-chain` (single-node ledger).
Scope: genesis/faucet, block height + prev_hash, mining blocks tersimpan,
`cargo test` lolos. Di luar scope (fase berikutnya): persistence DeFi,
governance, P2P/konsensus, privacy/zkVM.

## Yang diperbaiki

### 1. Genesis / faucet yang bisa dipakai via RPC
- Akun genesis hardcoded `0x...` dihapus — alamat itu tidak pernah bisa
  dipakai lewat RPC (wajib bech32 `nusa1...`).
- Genesis allocation sekarang dari env, alamat bech32 asli:
  `GENESIS_ALLOCATIONS="nusa1...=1000000000000000,nusa1...=500000000000000"`
  (satuan base unit, 1 NUSA = 1.000.000.000.000 unit). Diterapkan dengan
  `ON CONFLICT DO NOTHING`, jadi restart tidak me-mint ulang / me-reset saldo.
- Dev faucet RPC baru `nusa_faucet`, **mati secara default**. Aktif hanya
  dengan `FAUCET_ENABLED=true` (lokal/dev saja — jangan pernah di node
  publik, ini mencetak saldo dari udara). Param: `["nusa1...", "amount"]`
  atau `[{"address": "...", "amount": "..."}]`, amount opsional, dibatasi
  `FAUCET_MAX_AMOUNT` (default 10 NUSA) dan cooldown per alamat
  `FAUCET_COOLDOWN_SECS` (default 60).
- RPC baru `nusa_getLatestBlock` untuk melihat tip chain.

### 2. Block height + prev_hash benar
- Chain fresh sekarang mulai dari **genesis block height 0** (hash
  deterministik `0xfc3275d8...`, prev_hash `0x000...0`), dibuat otomatis
  saat node start di DB kosong.
- Producer mengambil height + parent_hash **dari tip tersimpan di DB**,
  bukan counter in-memory: mempool kosong tidak menaikkan nomor (tidak ada
  gap lagi — dulu tx pertama masuk blok #12), dan restart melanjutkan dari
  tip DB persis.
- `insert_block` di storage layer menolak blok yang tidak berurutan
  (height != tip+1) atau prev_hash != hash tip, siapa pun produsernya.
- Eksekusi blok sequential sesuai urutan mempool (mode extreme/batched lama
  menghasilkan receipt tanpa menerapkan state — tidak dipakai lagi di jalur
  produksi). `GO_EVENT_URL=off` menonaktifkan push event ke Go core.
- Hash blok sekarang mencakup validator, hash tiap tx, nonce, difficulty,
  format `0x...` konsisten.

### 3. Mining blocks tersimpan, reward sekali per blok, rate waras
- Di `MINING_MODE`, miner adalah satu-satunya produser blok (validator
  producer nonaktif, tidak ada race height). Miner mengeksekusi tx mempool,
  menambang blok berikutnya di atas tip DB, **menyimpan bloknya dulu, baru**
  mengkredit reward (98% miner + 2% UBI pool) — sekali per blok tersimpan.
- Difficulty sekarang dihitung dalam **leading zero bits** (default 16,
  env `MINING_DIFFICULTY`). Perhitungan target lama membuat ~1 dari 16 hash
  lolos sehingga ribuan blok/detik "ditambang" tanpa disimpan.
- Interval minimum antar blok default 2000ms (env
  `MINING_BLOCK_INTERVAL_MS`) supaya mining dev lokal tidak menginflasi
  saldo berapa pun hashrate-nya.
- `get_last_block_hash()` hardcoded genesis dihapus; parent selalu tip DB.

### 4. `cargo test` compile + lolos (37 test)
- `WorldState::new_in_memory()` diimplementasikan beneran: backend
  in-memory dengan semantik akun/blok/tx yang sama (termasuk genesis block
  dan validasi blok berurutan), plus helper `set_balance`/`set_sequence`.
  Backend Postgres tetap jalur produksi.
- Test yang dibangun dengan struct `NusaTxV1` lama dilengkapi field-nya
  (`version`, `memo`, `chain_id`, `pubkey`, `signature: [u8; 64]`, pq).
- `parallel_tests`: sequence helper diperbaiki 0 per pengirim berbeda
  (dulu `sequence: i` membuat 99/100 tx diam-diam gagal dan test cuma
  menghitung receipt); assert diperkuat jadi semua tx harus sukses.
  Test konflik: tx sekuensial 0..4 dari pengirim sama sekarang diasertakan
  **semua sukses** (assert lama mengharapkan kegagalan, yang berarti tx
  valid berurutan dari satu akun tidak akan pernah bisa satu blok).
- Bug Block-STM yang ketemu dari test itu diperbaiki: kandidat yang gagal
  di snapshot awal (sequence baru valid setelah tx sebelumnya diterapkan)
  sekarang di-re-execute terhadap state terkini, bukan langsung gagal.
  Self-transfer juga tidak lagi menimpa write pengirim.
- `executor_extreme`: verifikasi signature sekarang terhadap
  `hash_unsigned(encode_unsigned())` (dulu terhadap byte string hex
  `tx.hash`, jadi semua verifikasi selalu gagal); test memakai tx
  bertanda tangan asli.
- `gpu_verify` test: `rand_core::OsRng` (rand 0.9 OsRng tidak implement
  trait rand_core 0.6 yang dibutuhkan ed25519-dalek 2) + tipe slice.
- `Cargo.lock` sekarang ikut ter-commit (memperbaiki
  `docker/Dockerfile` yang `COPY Cargo.lock` tapi lock-nya tidak ada).

## File yang diubah
- `src/main.rs` — genesis allocations dari env, producer nonaktif saat mining
- `src/core/state.rs` — backend in-memory, genesis block, `latest_block`,
  validasi `insert_block`, `set_balance`/`set_sequence`
- `src/core/block.rs` — hash blok lengkap + format 0x
- `src/core/block_stm.rs` — re-execute kandidat gagal/konflik, self-transfer
- `src/core/parallel_tests.rs` — konstruksi tx + assert yang benar
- `src/core/executor_extreme.rs` — verifikasi signature + test tx asli
- `src/core/gpu_verify.rs` — OsRng rand_core + tipe test
- `src/consensus/producer.rs` — tip dari DB, tanpa gap, lock, mode mining
- `src/consensus/miner.rs` — blok disimpan lalu reward, difficulty bit,
  interval minimum, test mining
- `src/rpc/server.rs` — `nusa_faucet` (dev-gated), `nusa_getLatestBlock`
- `Cargo.lock`, `CHANGES-FOUNDATION.md` (file ini)

## Cara menjalankan acceptance flow
Butuh Postgres dan `DATABASE_URL`. Contoh lokal:

```bash
cargo build
DATABASE_URL=postgres://nusa@127.0.0.1:55433/nusa_chain \
GO_EVENT_URL=off FAUCET_ENABLED=true \
./target/debug/nusa-node
```

```bash
# tip (genesis #0 di DB fresh)
curl -s localhost:8545 -d '{"jsonrpc":"2.0","method":"nusa_getLatestBlock","params":[],"id":1}'
# danai akun baru tanpa edit DB manual
curl -s localhost:8545 -d '{"jsonrpc":"2.0","method":"nusa_faucet","params":["nusa1..."],"id":1}'
# buat + kirim tx
NUSA_PRIVKEY=<hex32> NUSA_TO=nusa1... NUSA_AMOUNT=10000 NUSA_SEQUENCE=0 \
  ./target/debug/gen_nusa_tx   # ambil "Raw tx hex"
curl -s localhost:8545 -d '{"jsonrpc":"2.0","method":"nusa_sendRawTx","params":["0x..."],"id":1}'
```

Mining lokal: tambah `MINING_MODE=true MINER_ADDRESS=nusa1...`
(opsional `MINING_DIFFICULTY`, `MINING_BLOCK_INTERVAL_MS`).

## Bukti acceptance (12 Des 2026, Postgres fresh, sandbox lokal)
- Genesis #0 `0xfc3275d806787851...` → faucet 10 NUSA ke akun baru (tanpa
  insert DB manual) → tx masuk **blok #1** `0xc764e3125b2c0177...`,
  prev_hash = hash genesis, saldo/sequence benar. Idle 3 detik: height
  tetap 1 (tidak ada gap).
- Restart node: tip tetap #1, saldo utuh → tx kedua masuk **blok #2**
  `0x3158efa8ce8fa32c...`, prev_hash = hash blok #1.
- Mining (default difficulty 16 bit, interval 2000ms): 7 detik → **4 blok**
  (#3–#6) tersimpan berurutan terlink, hash diawali `0x0000...`, saldo
  miner bertambah tepat 4 × 49 NUSA. Faucet terkonfirmasi mati tanpa
  `FAUCET_ENABLED`.
- `cargo test`: **37 passed, 0 failed** (15 lib + 22 bin).
  `cargo build`: sukses.

## Berikutnya (belum dikerjakan)
Persistence state DeFi/token (masih HashMap in-memory), governance
(tabel + SQL injection), P2P + konsensus beneran, privacy/zkVM nyata,
auth RPC, wallet/explorer yang jalan.
