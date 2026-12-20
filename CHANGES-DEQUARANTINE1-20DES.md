# De-karantina batch 1 — web3-client, monitoring, pq-ffi (20 Des 2026 malam)

Arahan Zahran: semua terimplementasi dan terintegrasi, tidak ada kode
tidak terpakai. Karantina Wave 1 adalah antrean fix-and-restore, bukan
rumah permanen. Batch ini menghidupkan tiga item pertama dengan fix
nyata + tes; sisanya (kms tulis ulang aman, executor variants,
benchmark pengukuran nyata, 16 package Go orphan) menyusul di batch
harian berikutnya.

## web3-client/ — client nyata, signing nyata
- Library ESM zero-dependency (`web3-client/index.mjs`, Node ≥18 fetch)
  untuk permukaan RPC aktual node: `eth_*`/`net_*`/`web3_*`/`nusa_*`,
  error JSON-RPC diteruskan apa adanya, `eth_call` dsb. menampilkan
  error no-EVM jujur dari node.
- Signing Ed25519 memakai primitif `wallet-app/lib.mjs`
  (`buildSignedTx` → `nusa_sendRawTx`); `sendTransfer` memverifikasi
  chain-id sebelum signing dan menolak kirim bila mismatch.
- Signing secp256k1 tx v3 diimplementasikan (ECDSA RFC 6979, Keccak-256,
  RLP; EIP-155 + EIP-1559) — contoh transaksi EIP-155 direproduksi
  byte-for-byte di tes. Catatan jujur: aritmetika BigInt tidak
  constant-time; untuk kunci serius pakai wallet eksternal +
  `eth_sendRawTransaction` pass-through.
- Contoh lama yang basi (deploy-contract, metode `nusa_tokenInfo` dsb.)
  diganti tiga contoh yang jalan; kunci hanya dari env.
- Tes: `node web3-client/test.mjs` 10/10 grup lulus (mock node +
  vektor spesifikasi; belum diuji ke node hidup, testnet OFF).

## monitoring/ — Prometheus + Grafana ter-wire ke metrik nyata
- `monitoring/prometheus/prometheus.yml` scrape `nusa-node:8545/metrics`
  (endpoint nyata node: `nusa_block_height`, `nusa_tx_total`).
- Compose: service `prometheus` baru (127.0.0.1:9090, volume data,
  healthcheck), Grafana provisioning dari
  `monitoring/grafana/provisioning` dengan datasource
  `http://prometheus:9090`.
- Dashboard hanya query seri nyata (`up`, `nusa_block_height`,
  `nusa_tx_total`, `rate(nusa_tx_total[5m])` dilabeli observed tx/s,
  bukan benchmark kapasitas). Dashboard lama berkonstanta karangan
  (50000 TPS/12345/100 validator) dan kode monitoring Go/Python lama
  yang mengarang ekonomi/keamanan dihapus; riwayat tetap di git.
- Tes wiring statis `node monitoring/test.mjs` lulus. Docker tidak
  tersedia di VM ini, jadi `docker compose config`/stack hidup belum
  terverifikasi; validasi berupa parse YAML/JSON + tes statis.
- `/metrics` node belum terautentikasi (kondisi lama), dicatat di
  `monitoring/README.md`.

## pq-ffi/ — library FFI teruji + consumer
- Kembali ke workspace (`members = [".", "l2-vm", "pq-ffi"]`),
  crate-type cdylib+rlib, header C `pq-ffi/include/nusa_pq.h`,
  contoh consumer `pq-ffi/examples/pq_roundtrip.rs` yang benar-benar
  memanggil C ABI (dilithium2, SPHINCS+-SHA2-128f, ed25519).
- 10 tes: roundtrip dilithium2/3/5 + SPHINCS+ 128f + ed25519, tamper
  ditolak, null-pointer misuse tidak crash, protokol buffer-too-small
  melaporkan ukuran yang dibutuhkan tanpa menulis, skema tidak dikenal
  ditolak.
- Bug jujur diperbaiki: alias `dilithium*-aes` yang diam-diam menjalankan
  implementasi non-AES sekarang ditolak unsupported; panjang kunci/sig
  ditegakkan persis; semua fungsi ekspor dilindungi `catch_unwind`.
- Batas jujur: belum ada consumer produksi di repo (library untuk wallet
  eksternal); Dilithium/SPHINCS+ pra-standar PQClean, bukan FIPS
  204/205. Consumer C terkompilasi melawan header + .so terverifikasi.

## Verifikasi batch
Lihat laporan batch: tes workspace penuh, tes JS web3-client +
monitoring, scan rahasia diff. Tombstone path lama untuk tiga item ini
terganti file nyata; sisa archive (kms, rust-core, l1-core-pkg,
scripts, examples) adalah antrean batch harian berikutnya.
