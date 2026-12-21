# Batch 22 — Emisi & Bootstrap Validator (21 Des 2026)

Menutup rekomendasi batch 22 dari audit internal batch 21
(`audit-nusachain1.0-21des-batch21.md`): emisi tanpa block-time
minimum (~120× desain), satu staker 1 NUSA bisa membuang static
validator set, dan parameter konsensus env yang tidak terikat
genesis/handshake. Tanpa fee dinamis (dicoret Zahran), tanpa
QRIS/payment, testnet/VPS tetap OFF, arsitektur tidak berubah.

## 1. Minimum block time konsensus (penyebut emisi)

- Env `NUSA_MIN_BLOCK_TIME_SECS`, **default 12 detik**.
  TOKENOMICS mengasumsi 2 menit/blok (reward 50 NUSA, era
  190.000 blok). 12 detik adalah parameter interim konservatif
  menunggu keputusan block-time Zahran: emisi era-0 terbatas
  **≤ 7.200 blok/hari = ≤ 360.000 NUSA/hari** (sebelumnya
  ~1 blok/detik ≈ 4,32 juta NUSA/hari, era habis ~2,2 hari;
  sekarang era minimal ~26 hari). Kapasitas per blok
  (2.500 tx) tetap jauh di atas ~149 TPS finalized terukur.
  Menaikkan ke 120 detik menyamai TOKENOMICS persis — itu
  perubahan config hash, semua peer harus sepakat, dan harus
  ditetapkan sebelum genesis/public testnet.
- **Floor produksi fail-closed 6 detik**: pada
  `NUSA_NETWORK=mainnet|testnet` atau `NUSA_PRODUCTION=true|1`,
  nilai env di bawah 6 di-clamp naik, tidak pernah dihormati.
  Dev (tanpa marker produksi) boleh override lebih rendah;
  test memakai 1 detik.
- Penegakan deterministik di tiga titik:
  - `consensus_tick`: proposer jujur tidak propose blok fresh
    sebelum wall-clock mencapai `tip_ts + min_block_time`
    (re-proposal proposal terkunci mempertahankan timestamp
    asli yang sudah memenuhi bound terhadap parent).
  - `build_fresh_proposal`: tidak future-date untuk mencapai
    bound; bila belum waktunya, tidak propose.
  - Validasi proposal (`on_proposal`) dan apply/sync
    (`apply_block_payload`): `timestamp >= parent + min`
    wajib, selain aturan lama (positif, > tip, drift masa
    depan ≤ 60 detik). Bound hanya bergantung pada timestamp
    parent/proposal + parameter terikat config hash.
- Catatan upgrade: bound berlaku untuk semua height yang
  di-apply, jadi menaikkan parameter di chain dev lama yang
  bloknya lebih rapat akan menolak sync blok lama. Tetapkan
  sebelum genesis/public testnet (testnet masih OFF); chain
  dev lama di-reset. Producer single-node (non-konsensus, dev)
  dan miner PoW tidak diubah batch ini — keputusan miner
  masih pending Zahran.

## 2. Config hash handshake (parameter terikat genesis)

- `ConsensusConfig::config_hash()` = SHA-256 atas material
  kanonis `nusa-consensus-config:v1`: chain id, genesis hash,
  static validator set (berurutan), epoch blocks, min
  validator stake, max active validators, min block time,
  auth window, batas blok (max txs/ops/bytes), governance
  quorum, executor mode (dinormalisasi seperti
  `ExecutorMode::parse`, alias hash identik), dan flag UBI
  operator-verify (dinormalisasi seperti konsumennya).
- Hello handshake P2P membawa `config_hash`; peer dengan hash
  berbeda — atau kosong (pre-batch-22) — **ditolak sebelum
  autentikasi selesai**, dengan pesan yang menyebut parameter
  yang harus diselaraskan. Divergensi parameter terdeteksi saat
  connect, bukan sebagai state-hash halt belakangan.
- `GET /p2p/status` mengekspos `config_hash` dan
  `min_block_time_secs` untuk diagnosis operator.

## 3. Bootstrap validator set + cap bobot

- **Min stake default naik 1 → 1000 NUSA**
  (`1_000_000_000_000_000` base units, selaras validator-kit).
  Env `MIN_VALIDATOR_STAKE` override di dev; produksi
  meng-clamp nilai di bawah default naik ke default. Resolusi
  yang sama dipakai `ConsensusConfig`, single-node producer,
  dan `module_log::min_validator_stake` (unsuspend).
- **Static set tidak lagi dibuang oleh 1 staker**:
  `select_top_n_validators` menggabungkan static VALIDATORS
  (urutan env) + staker eligible (urutan stake) sampai
  stake-set boleh menggantikan static, yaitu bila
  **≥ 4 staker eligible DAN jumlah staker ≥ jumlah static
  validator**. Tanpa static set, staker eligible adalah set
  (bootstrap/dev). Suspended/jailed tetap dikeluarkan.
- **Cap bobot efektif 1/3 total efektif** (`bft::
  cap_validator_weights`, fixed-point deterministik): tidak
  ada validator tunggal yang bisa mencapai quorum >2/3
  sendirian bila set aktif > 1, seberapa pun konsentrasi
  stake-nya. Diterapkan saat snapshot epoch dibuat
  (`weights_from_stakes`), dan defensif ulang di
  `vote_tally`/`effective_weights`/`has_round_skip_quorum`
  sehingga snapshot lama/korup pun tidak bisa memberi >1/3.
  Konsekuensi aritmetika: set 2 validator → keduanya tercap
  ke bobot lebih kecil; set 3 → distribusi runtuh mendekati
  equal (maks 1/3 untuk 3 anggota hanya feasible near-equal).
  Set 1 validator tidak diubah (bootstrap/dev tetap finalize).
- **Quorum > 1 signer bila set > 1**: `vote_tally` mensyaratkan
  ≥ 2 signer berbeda dalam mode apa pun bila validator aktif
  lebih dari satu.

## Test

Test adversarial baru (5):

- `batch22_min_block_time_bounds_emission` — default/floor/
  override; blok parent+1 dan parent+11 ditolak pada default
  12, parent+12 diterima, future-dating tidak menembus bound.
- `batch22_min_validator_stake_default_and_production_floor`.
- `batch22_single_staker_cannot_discard_static_set` — staker
  1000 NUSA bergabung tanpa membuang 3 static (set 4, bobot
  tercap ≤1/3); staker 1 NUSA tidak eligible; penggantian
  hanya pada ≥4 staker dan ≥ jumlah static.
- `batch22_config_hash_detects_parameter_mismatch` — setiap
  parameter terikat mengubah hash; alias/default normalisasi
  identik.
- `batch22_weight_cap_single_validator_never_finalizes_alone`
  — 99/1/1 runtuh equal, whale sendirian bukan quorum; set 2
  butuh 2 signer; fixed-point ≤1/3; set 1 tidak diubah.

Test lama yang ekspektasinya berubah karena cap (perilaku baru
yang memang diminta, angka disesuaikan bukan dilemahkan):
`weighted_quorum_unequal_stakes` (whale 60/100 tercap 20,
total efektif 60, threshold 41) dan gate weighted epoch
(whale 40→30 total 90 threshold 61; epoch-2 v9 105→47,5 total
142,5; split equivocation terburuk 60 vs 60, keduanya di bawah
threshold). Literal `ConsensusConfig` di test memakai
`min_block_time_secs: 1` (override dev).

Hasil: `cargo test --workspace --locked` **593 passed / 0
failed / 9 ignored** (588 batch 21 + 5 baru).

## Sisa / keputusan Zahran

- Block-time final (12 detik interim vs 120 detik TOKENOMICS)
  dan min stake final (1000 NUSA interim) — tetapkan sebelum
  genesis/public testnet; perubahan = config hash baru.
- Batch 23 berikutnya (audit): UBI default operator-verify,
  binding deployer `/v1/wasm/deploy`, binding from_address
  bridge burn, savepoint per module-op.
- Belum terbukti: multi-machine apa pun (handshake config hash
  baru teruji unit, belum antar-mesin), external audit.
