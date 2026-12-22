# Roadmap Implementasi Nusachain1.0 — 20 Desember 2026

Program multi-wave untuk menutup semua gap audit 20 Desember 2026
(82 butir: A23 wired+tested, B17 wired sebagian, C12 kode tidak wired,
D18 stub/placeholder, E12 diklaim tapi absen). Prinsip: fitur dianggap
selesai hanya bila **wired + tested**; selain itu tetap tercatat jujur
di sini sebagai pekerjaan tersisa. Tidak ada fitur yang dipalsukan.

Wave 1 (selesai, lihat `CHANGES-WAVE1-20DES.md`): pembersihan klaim,
fix permukaan/auth/route, frontend jujur, karantina kode
berbahaya/yatim ke `archive/`. Arahan Zahran 20 Des malam: karantina
adalah antrean fix-and-restore — semua terimplementasi dan terintegrasi,
tidak ada kode tidak terpakai. De-karantina batch 1 (selesai, lihat
`CHANGES-DEQUARANTINE1-20DES.md`): web3-client, monitoring, pq-ffi
hidup lagi dengan fix + tes. De-karantina batch 2 (selesai, lihat
`CHANGES-DEQUARANTINE2-20DES.md`): executor variants eksekusi nyata
+ benchmark pengukuran nyata hidup lagi. De-karantina batch 3 (selesai, lihat
`CHANGES-DEQUARANTINE3-20DES.md`): kms ditulis ulang aman dari nol
(BIP39 acak, Ed25519, keyfile scrypt+AES-256-GCM kompatibel
wallet-app) dan 16 package Go orphan di-wire ke sidecar cmd/nusa
sebagai modul non-otoritatif dengan tes. De-karantina batch 4
(selesai, lihat `CHANGES-DEQUARANTINE4-20DES.md`): generator executor
palsu di `archive/scripts/` ditulis ulang sebagai optimizer jujur
`scripts/executor_optimizer.py` (ukur ekuivalensi + timing, rekomendasi
hanya di atas ambang margin) dan L3 trading bot mendapat loop polling
dry-run-default dengan kill switch + batas posisi/rugi harian, ter-deploy
via compose profile `trading`. Archive kini kosong dari item kode di
tree lokal kanonis (batch 5 menghapus `archive/` 73 file dari tree).
Batch 5 (selesai, lihat `CHANGES-BATCH5-20DES.md`): item S audit v2 —
`archive/` (73 file) + tombstone Wave-1 dihapus dari tree, CLI
`kms/cmd/kms` yang hilang di remote dipulihkan, default PQ disamakan
OFF di semua permukaan (kode/compose/validator-kit/env; L3 + web
wallet Ed25519-only tidak lagi berpotensi tertolak stack resmi),
banner superseded 3 dokumen sisa, startup banner jujur, CORS explorer
tidak lagi `*`, `gen_nusa_tx` berhenti mencetak private key.

Ukuran: S = kecil (jam), M = menengah (hari), L = besar (minggu+).
Kolom "Butuh Zahran" = keputusan/kredensial/dependensi eksternal yang
tidak boleh diputuskan sepihak.

## Wave 2 — Core (prioritas audit 4–10 + sisa C/D)

| # | Item | Sudah ada | Yang kurang | Ukuran | Butuh Zahran |
|---|---|---|---|---|---|
| 2.1 | Miner PoW: perbaiki atau matikan | Miner dasar wired (B17); cap 19M ditegakkan di jalur miner (gate 4); pajak UBI 2% kini ke `system:ubi-pool` kanonis (batch 12, sebelumnya placeholder terdampar) | Module op tidak dieksekusi di jalur miner; keputusan PoW dipertahankan/dimatikan belum diambil | M | Keputusan: PoW dipertahankan atau dimatikan dari jalur produksi |
| 2.2 | Hard cap suplai global | **Selesai (21 Des 2026): cap diputuskan 19.000.000 NUSA** (5.000.000 + bakar 1jt ke wallet Satoshi tidak diadopsi); ditegakkan di semua jalur mint native (genesis, BFT reward, miner PoW, faucet) via invariant gate 4 `total_minted <= MAX_SUPPLY` | — | M | — |
| 2.3 | Dev fund vesting lock | Accounting di supply summary, 950.000 NUSA di `system:dev-fund` | Lock jadwal unlock ditegakkan di transfer; alamat dev fund masih placeholder; tidak ada multisig 3-of-5 | M | Alamat dev fund nyata + jadwal vesting + pemegang kunci multisig |
| 2.4 | UBI verifikasi nyata | Mekanis: pool, claim 5 NUSA/24 jam, cooldown (A10); proof palsu web wallet sudah dicabut Wave 1 | Verifikasi eksternal (WorldID/Gitcoin) atau default `UBI_REQUIRE_OPERATOR_VERIFY=true`; core hanya menyimpan `proof_id` | M | Pilihan provider verifikasi + kredensial API (World ID app id dsb.) atau kebijakan operator |
| 2.5 | Bridge: `mint_wrapped` kredit nyata | Committee-attested deposit EVM→Nusa (B5/B12) | SELESAI batch 6: kredit WNUSA nyata reserve→recipient, invariant outstanding==backing fail-closed, burn sebelum unlock, simbol WNUSA reserved | S–M | — |
| 2.6 | Bridge: vault Solidity + relayer withdraw | Relayer deposit satu arah | Kontrak vault di EVM + relayer withdraw Nusa→EVM, atau nyatakan resmi deposit-only | L | Keputusan arah bridge + chain EVM target + dana gas/kunci deployer |
| 2.7 | Bridge: pisah seed committee | Threshold ≥2 co-signer di kode | Semua seed relayer di satu host (env) — threshold belum desentralisasi nyata | M | Host/operator terpisah untuk tiap co-signer |
| 2.8 | ~~L3 trading bot loop + deploy~~ SELESAI de-karantina batch 4 | Loop polling dry-run-default, kill switch, batas posisi/rugi harian, compose profile `trading`, tes mock | Live trading tetap butuh keputusan + testnet hidup | M | Apakah bot boleh kirim transaksi nyata di testnet (TRADING_LIVE_ENABLED) |
| 2.9 | AI contract auditor nyata | SELESAI batch 6+18: Solidity rule engine NUSA000-016; **batch 18 (21 Des): parser WAT struktural nyata** (komentar `;;`/`(; ;)` bersarang, escape string, import/export/global/memory/table/start/elem/data/type, instruksi plain+folded, call graph transitif) + aturan NUSA101-113 ber-ground-truth allowlist `nusa.*` di `src/vm/wasm.rs`, corpus auditor 60 tes, confidence WAT coverage-derived cap 70, malformed/unknown WAT fail-closed `analyzed=False` | Heuristik bukan bukti; GC/rec/tag/exception partial (NUSA113); validasi tipe WASM penuh tidak dilakukan | M | — |
| 2.10 | PQ selaras di L3/wallet | Dilithium2 tx v2 + signed module request, default OFF | Signing PQ di L3 Python + web wallet; kebijakan `NUSA_REQUIRE_PQ` konsisten sejak batch 5: default OFF di semua permukaan; signing PQ L3/wallet tetap kurang | M | Kebijakan: PQ wajib atau opsional |
| 2.11 | ~~Block-STM / parallel executor aman~~ SELESAI batch 7 | Semua mode executor ter-wire di jalur produksi via `NUSA_EXECUTOR_MODE` (default sequential), ekuivalensi teruji, parallel executor ditulis ulang deterministik, benchmark in-memory 8 mode | Benchmark finalized per mode di jaringan multi-validator hidup sebelum mode non-sequential jadi default | L | — |
| 2.12 | ~~State/ultra cache + MiningPool + core/governance.rs yatim~~ SELESAI batch 7 | Cache dua level di read path WorldState (bypass ambient, invalidasi commit/rollback/mutasi, tes stale-read), MiningPool ter-wire ke miner di balik flag default off, duplikat core/governance diganti tally tunggal yang dipakai RPC, Go sidecar jadi service compose, pq-ffi punya konsumen CLI operator | Verifikasi stack Docker hidup; keputusan miner PoW tetap menunggu | S–M | Miner PoW dipertahankan/dimatikan |
| 2.13 | Explorer indexer SELESAI batch 10 (21 Des); API Pages tersisa | Indexer nyata: poller RPC fail-closed, store JSONL persisten, reorg rollback, API dari index + /api/stats, tes mock-node 13/13 -race | Deploy publik + konfigurasi API agar GitHub Pages tidak offline default; verifikasi vs node live | M | Hosting API explorer (domain/server) |
| 2.14 | Web wallet eth_*/Add Network SELESAI batch 10 (21 Des), uji live tersisa | EIP-3085 Add Network mainnet/testnet, saldo eth_getBalance, kirim via injected wallet (tx v3), chain-id mismatch penolakan keras, tes 16/16; signing eth lokal honest-disabled (Ed25519 bukan secp256k1) | Uji Add Network + transfer dari MetaMask/Trust ke RPC testnet hidup | M | RPC testnet hidup (lihat 3.5) |
| 2.15 | ~~CI lengkap~~ SELESAI batch 9 (21 Des) | 6 job: cargo --workspace, Go explorer/l1-core/kms vet+test, Python L3, Node + web3-client + monitoring, docker build 4 Dockerfile, boot-test Postgres service | Bukti hijau di GitHub Actions setelah push (docker build belum terverifikasi lokal, tidak ada Docker di VM) | S | Izin workflows bila push workflow ditolak |
| 2.16 | ~~Grafana/Prometheus~~ SELESAI de-karantina batch 1 | Prometheus scrape `/metrics` node, Grafana datasource+dashboard seri nyata, tes wiring statis | Verifikasi stack hidup saat Docker tersedia | S | — |
| 2.17 | GameFi achievement | Struct `Achievement` + `Player.achievements` (C12) | Tidak ada route buat, kriteria unlock, sumber dana reward | S (setelah keputusan) | (a) siapa buat achievement + set reward, (b) apa yang meng-unlock, (c) sumber payout + cap |
| 2.18 | Stub D lain | SELESAI batch 6+8 (21 Des): contract call WASM nyata, aes AES-256-GCM, upgrade versioned+otorisasi+rollback DAN ter-wire ke startup fail-closed (batch 8), flashloan callback in-process + eksternal via WASM host imports (batch 8), privacy legacy dihapus, zkvm compress STARK agregat, private contracts dibangun di atas primitif shielded OFF default (batch 8), ABI params kontrak bertipe + registrasi deploy-time + RPC typed call (batch 9), proposal RPC upgrade bertanda tangan admin fail-closed (batch 9) | Sisa (diperbarui batch 21): registry kontrak persisten (batch 11) + registry WASM tereplikasi & terikat state hash (batch 19) + host storage persisten (batch 16); sisa nyata: batas privasi private contracts (hash ~64-bit, viewing key simetris, bukti kontinuitas bukan kebenaran eksekusi WASM) | M | — |
| 2.19 | Governance diperkuat | Escrow + cancel wired (Wave 1), 1 akun 1 suara, quorum default 1; determinisme op governance terbukti in-process (batch 20, store in-memory semantik identik Postgres) | Bobot stake/snapshot, quorum nyata untuk nilai riil | M | Parameter governance (quorum, bobot) |
| 2.20 | Token/NFT approve/allowance/mint-burn; WASM route host storage; stablecoin rebalance | Registry + marketplace + lending inti (B1–B4), route WASM stateless (B9); **batch 14 (21 Des): ERC-20-like approve/allowance/transferFrom wired+tested** (actor-bound owner/spender, persist snapshot, reserved/system diblokir di jalur allowance); **batch 15 (21 Des): ERC-721-like NFT approve/setApprovalForAll/transferFrom wired+tested** (actor-bound caller/owner/spender, approval bersih saat transfer, persist snapshot + legacy compat, reserved/system diblokir di jalur approval); **batch 16 (21 Des): WASM host storage wired+tested** (`nusa.storage_len/get/set/delete` per kontrak, cap key/value/entri/total, commit hanya sukses/trap rollback, persist module_state `wasm-storage`+`wasm-rpc-registry` + snapshot ContractEngine v2, row lokal dikecualikan dari state hash, `/wasm/call` read-only nyata); **batch 17 (21 Des): stablecoin rebalance nyata ber-backing** (ekspansi dibatasi excess collateral di CR dasar 150%, invariant accounting exact cap−reserve==ledger fail-closed, step integer supply/100, feed collateral basi fail-closed di semua cabang) | mint/burn fungible (otoritas creator tidak persisten di model ERC20 — butuh keputusan) | M | Keputusan otoritas mint/burn fungible |
| 2.21 | ~~Verifikasi boot HTTP + Postgres~~ SELESAI batch 9 (21 Des) | `scripts/boot_test_postgres.py` lulus nyata lokal (pgserver user-space): boot, faucet, transfer, produce_block height 0→1, restart tip+saldo persisten, lanjut height 2, test escrow governance PG lulus; job CI boot-test dengan service postgres:16 | Bukti hijau di GitHub Actions setelah push | S | — |

## Wave 3 — Arsitektur / jaringan (prioritas audit 11–12 + E)

| # | Item | Sudah ada | Yang kurang | Ukuran | Butuh Zahran |
|---|---|---|---|---|---|
| 3.1 | EVM/Solidity (atau Move/Multi-VM) | `eth_*` transfer native saja; `eth_call` error no-EVM jujur | VM kontrak nyata = proyek arsitektur besar; **KEPUTUSAN FOUNDER 22 Des (batch 72): EVM** — fondasi interpreter tahap 1 landed (`src/vm/evm.rs`, teruji, belum wired konsensus/eth_call); WASM tetap jalan; tahap integrasi: storage kontrak tereplikasi, CREATE/CALL, gas parity, precompiles | L | DIPUTUSKAN Founder 22 Des: EVM dibangun bertahap |
| 3.2 | PQ di konsensus | Ed25519 vote/proposal/handshake; PQ di tx/modul | Dilithium2 (atau skema lain) di vote/proposal/handshake + ukuran pesan | L | Pilihan skema + toleransi overhead |
| 3.3 | BLS aggregation konsensus | Batch 24: klaim KZG DICABUT — commitment bytecode WASM sekarang hash BLAKE3, crate `ark-*`/gnark KZG (setup seed publik/tau dikenal) dihapus; BLS aggregation tetap belum ada | BLS nyata + setup terpercaya bila memang dibutuhkan | L | Keputusan bangun vs tetap tanpa BLS |
| 3.4 | Light client Ethereum trustless | Committee-attested checkpoint | Verifikasi konsensus Ethereum/Merkle-Patricia/BLS sync committee | L | — (tetap committee-attested sampai ini ada; jangan diklaim trustless) |
| 3.5 | Testnet publik + seed + validator independen | Validator kit (B14), compose single-node | Seed node nyata, validator independen multi-host, RPC publik testnet menjawab, faucet testnet | L | Server/VPS + domain + operator validator independen |
| 3.6 | Shielded hash + anonymity set; ZK STF di sirkuit | Batch 24: otorisasi shielded/private-contract terikat hash commitment BLAKE3 + tanda tangan Ed25519 per record (forgery aljabar s1 gagal), guest mengikat leaf_index, snapshot v1 ditolak; TAPI withdraw v2 linkable ke deposit (bukan unlinkable), hash aljabar di sirkuit tetap kustom ~64-bit, OFF default; ZK rollup mengikat root saja | Hash teraudit di sirkuit (Poseidon2) untuk unlinkability nyata, anonymity lebih besar, STF di dalam sirkuit | L | — |
| 3.7 | Sharding/IPFS/IBC/WebSocket | Tidak ada (E12, klaim dokumen lama sudah dibanner Wave 1) | Masing-masing proyek arsitektur sendiri | L | Keputusan mana yang benar-benar diinginkan |
| 3.8 | Audit keamanan eksternal | Audit internal 20 Des 2026 | Audit eksternal konsensus/bridge/shielded/UBI sebelum mainnet bernilai riil | L | Budget + auditor eksternal |

## Yang TIDAK dibangun sebagai klaim

- **TurboBFT** — nama klaim, bukan fitur hilang. Yang ada Tendermint-style
  BFT (prevote/precommit, locking, weighted quorum) dan itu nyata+teruji.
  Solusinya penamaan jujur (sudah di Wave 1), bukan membangun "TurboBFT".
- **kms/** — versi lama (mnemonic deterministik berbahaya) sudah
  dihapus; `kms/` saat ini adalah penulisan ulang aman de-karantina
  batch 3 (BIP39 acak, Ed25519, keyfile scrypt+AES-256-GCM kompatibel
  wallet-app). Jangan hidupkan lagi kode lama dari riwayat git.
- **Benchmark TPS teoretis / 50K** — angka in-memory, bukan throughput
  chain. Ukuran resmi: finalized TPS `scripts/benchmark_tps.py`.
- **Executor variants** — SELESAI de-karantina batch 2: receipt dari
  apply nyata, ekuivalen sequential (teruji). Paralelisme produksi
  tetap lewat 2.11 dengan verifikasi.
- **Mainnet bernilai riil** — tidak sebelum 3.5 + 3.8 selesai, apa pun
  label config-nya.

## Keputusan yang menunggu Zahran (ringkas)

1. ~~Nilai hard cap final (2.2)~~ — **diputuskan 21 Des 2026: 19.000.000 NUSA**, ditegakkan di semua jalur mint native.
2. Miner PoW dipertahankan atau dimatikan (2.1).
3. Alamat dev fund + vesting + multisig (2.3).
4. Provider verifikasi UBI + kredensial, atau operator-verify default (2.4).
5. Arah bridge: withdraw/vault dibangun atau deposit-only resmi (2.6).
6. GameFi achievement: pembuat, kriteria unlock, sumber reward (2.17).
7. EVM DIPUTUSKAN Founder 22 Des, tahap 1 batch 72 (3.1); BLS/sharding/IPFS/IBC (3.3/3.7).
8. Server/domain/operator untuk testnet publik (3.5) dan budget audit
   eksternal (3.8).

Batch 21 (selesai, lihat `CHANGES-BATCH21-21DES.md`): sapuan klaim
jujur README/docs/whitepaper/tokenomics/roadmap vs state batch
13–20 + pembersihan warning dead-code yang aman (import tak terpakai,
dependensi tak terpakai, helper mati); kode fitur decision-gated
tidak dihapus. Testnet tetap OFF, audit eksternal belum ada.

## Gerbang publikasi (Zahran, 21 Des 2026)

1. 10 validator independen state root identik — terbukti in-process
   termasuk stake-weighted lewat rotasi epoch nyata (batch 20);
   multi-mesin belum (butuh testnet, decision-gated).
2. Aman saat sebagian validator offline/equivocation — terbukti
   in-process end-to-end, equal-weight (batch 12) dan
   stake-weighted: whale offline halt aman, equivocation
   minoritas weight tidak bisa finalisasi konflik (batch 20);
   multi-mesin belum.
3. Fraud proof tidak bisa me-revert transaksi valid — **LULUS batch 10**
   (9 tes adversarial; batas: re-eksekusi node bukan proof trustless,
   liveness sequencer tunggal — lihat CHANGES-BATCH10-21DES.md;
   snapshot MAC HMAC-SHA256 ditambahkan batch 11).
4. Satu invariant suplai semua jalur mint/genesis/faucet/reward/burn —
   cap 19.000.000 NUSA diputuskan 21 Des 2026 dan ditegakkan di semua jalur mint native (gate 4); sisa: pembuktian multi-mesin.
