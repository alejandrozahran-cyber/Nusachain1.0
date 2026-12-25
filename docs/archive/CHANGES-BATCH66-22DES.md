# Batch 66 — Alokasi terkunci 19jt (dev 2jt + Founder 1jt + emisi publik 16jt), vesting + multisig terimplementasi (22 Des 2026)

Persetujuan eksplisit Founder Zahran ("Kunci gasssss") setelah
penjelasan risiko eksekusi: audit total + fix + commit + push
batch 66+. Tanpa anti-spam fee dinamis, tanpa QRIS/payment,
VPS/testnet tidak disentuh/dinyalakan, zahran-2-chain tidak
disentuh.

## Keputusan dikunci & implementasi

Cap 19.000.000 NUSA = dev fund 2.000.000 + Founder 1.000.000 +
emisi publik 16.000.000 (`MAX_SUPPLY`,
`DEV_FUND_GENESIS_ALLOCATION`, `FOUNDER_GENESIS_ALLOCATION`,
`PUBLIC_EMISSION_ALLOCATION` di `src/core/state.rs`; jumlah
ketiganya persis cap, dibuktikan tes). Dev lama 950k diganti
2jt; bucket Founder baru `system:founder-vesting`; keduanya
genesis di dalam cap, terhitung di `total_minted` sejak awal
(`GENESIS_ALLOCATION_TOTAL` = 3jt di `TokenomicsState::default`).

- **Emisi publik 16jt**: jadwal reward tidak diubah (50 NUSA,
  halving 190.000 blok); cap memotong era 2 (12,5): era 0+1 =
  14,25jt, sisa 1,75jt = 140.000 blok era 2, emisi berakhir
  height **520.000** (~2,0 tahun @120s design / ~72 hari @12s
  default; block time final tetap keputusan Founder). Split
  98/2 dari 16jt = 15.680.000 produser / 320.000 UBI pool.
- **Vesting (default aman tercatat, kedua bucket)**: cliff
  6 bulan (0 releasable, termasuk tepat di akhir bulan 6),
  lalu 24 rilis bulanan (bulan 7–30), kumulatif vested =
  alokasi × rilis/24, penuh di bulan 30. Jam vesting =
  `genesis_timestamp` tercatat saja (fallback tip/now di
  `supply_summary` dihapus — tidak ada unlocked sebelum
  genesis economics mulai). Interpretasi "cliff 6 + lepas
  bulanan 2 tahun" = total 30 bulan; bila Founder maksud
  total 24 bulan termasuk cliff, ubah konstanta sebelum
  genesis (coordinated upgrade, config-hash bound).
- **Multisig**: satu-satunya jalur spend bucket genesis =
  module op tereplikasi `POST /vesting/release`
  `{submitter, bucket, release_id, recipient, amount,
  signatures[]}`, dieksekusi di core seperti `validator/*`
  (deterministik, savepoint/ambient-tx, tanpa loopback).
  Verifikasi threshold co-signature Ed25519 distinct dari
  signer set bucket atas pesan kanonis yang mengikat
  chain/bucket/release_id/recipient/amount; amount ≤
  vested − released; `release_id` sekali pakai (replay
  approval oleh submitter lain ditolak); transfer unit yang
  sudah terhitung — tidak pernah mint, `total_minted` tidak
  bergerak. Submitter wajib signer (actor binding), authority
  adalah co-signature.
- **Konfigurasi, tanpa alamat invent**: signer/threshold dari
  env `NUSA_DEV_FUND_MULTISIG_SIGNERS/_THRESHOLD`,
  `NUSA_FOUNDER_MULTISIG_SIGNERS/_THRESHOLD`,
  `NUSA_FOUNDER_ADDRESS` (payout Founder HANYA ke alamat
  itu). Default threshold 3 (rekomendasi 3-of-5), floor
  production 2. Belum terkonfigurasi = release mustahil di
  mana pun (fail closed); di production node **menolak boot**
  bila signer < threshold, alamat invalid, atau
  `NUSA_FOUNDER_ADDRESS` kosong. Env diteruskan di
  docker-compose + validator-kit compose (default compose
  mainnet), didokumentasikan di `.env.example` +
  `deploy/vps/.env.mainnet.example`.
- **Tidak ada bucket keempat**: `GENESIS_ALLOCATIONS` ditolak
  di production (akan memakan emisi publik); faucet tetap
  forced-off mainnet/validator dan cap-counted di dev.
- **Config hash** mengikat alokasi + jadwal vesting + signer
  set/threshold/Founder address: peer beda konfigurasi gagal
  handshake, bukan divergen diam-diam.
- **Snapshot lama fail-closed**: tokenomics snapshot dengan
  `total_minted` < 3jt (state pra-batch-66 dev 950k) atau
  released > alokasi ditolak saat load — genesis baru /
  migrasi manual terkoordinasi, bukan lanjut diam-diam.
- `GET /supply` melaporkan per bucket: allocation, balance,
  vested, released, unlocked (releasable), locked; circulating
  mengurangkan locked kedua bucket + UBI pool. Explorer
  frontend konstanta/label disinkronkan.

## Audit jalur mint (gate 4, semua jalur)

- Genesis buckets: terhitung sekali di Default, akun dibuat
  create-if-absent di boot dengan konstanta yang sama.
- BFT `apply_block_economics`: capped, terhitung.
- PoW miner `credit_reward_ops` (+ pool `distribute_reward_in_tx`
  di dalamnya): capped ke sisa supply, hanya unit terkredit
  terhitung; `distribute_reward` standalone tetap wrapper
  tes/manual payout atas jumlah yang sudah terhitung
  (terdokumentasi, bukan jalur produksi).
- Faucet `mint_with_cap`: strict reject di cap, dev-only.
- `GENESIS_ALLOCATIONS` dev: marker exactly-once, over-cap
  fail-closed; production ditolak (di atas).
- UBI claim: debit pool, bukan mint (provider tetap pending;
  operator-verify default). Bridge/rollup/GameFi/governance/
  shielded/DEX/lending/stablecoin/marketplace: transfer
  escrow unit yang sudah termint, tidak menyentuh
  `total_minted`. Vesting release: transfer genesis.
- Raw `add_balance/create_account/set_balance`: primitif
  tes/bench/snapshot saja, tidak terekspos RPC produksi.

## Docs

TOKENOMICS.md ditulis ulang angkanya (alokasi, vesting/
multisig enforced, emisi berakhir 520.000, UBI lifetime
320k = 64.000 person-days, tabel distribusi, fair-launch
84,2% emisi publik; breakdown persen dev fund lama dihapus
sebagai design figure bukan komitmen), README tokenomics
disinkronkan. Dokumen SUPERSEDED ber-banner (MINING*,
UBI_SUSTAINABLE, GOVERNANCE_IMPLEMENTATION) tidak diubah.

## Tes

Baru: `batch66_vesting_release_cliff_replay_and_no_mint`
(cliff, batas 1/24, replay release_id, recipient system/
bucket asing, rilis penuh bulan 30, total_minted tidak
bergerak, snapshot pra-66 & released>alokasi fail-closed),
`batch66_vesting_multisig_fail_closed_and_threshold`
(boot validation production, floor threshold, threshold/
outsider/tamper, unconfigured fail-closed, Founder hanya ke
alamat terkonfigurasi, actor binding). Tes emisi/vesting/
gate-4/miner lama diperbarui ke angka terkunci (emisi berakhir
520.000 dibuktikan loop penuh).

`cargo test --workspace --locked`: **781 passed / 0 failed /
15 ignored** (777 batch 65 + 2 tes baru × lib/bin).

## Sisa / keputusan menunggu Founder

Alamat multisig (signer dev + Founder), threshold final,
`NUSA_FOUNDER_ADDRESS`, interpretasi vesting 30 vs 24 bulan
total, block time/min stake final, provider UBI, miner
keep/disable, bridge withdraw, aturan GameFi, EVM vs
WASM-only, testnet publik, audit eksternal, validator
independen. Gate 1–2 tetap in-process saja; TPS finalized
terukur ~149.
