# Batch 25 — Oracle Quorum, GameFi Berizin+Berbiaya, Liquidation Partial + Bad Debt (21 Des 2026)

Menutup rekomendasi batch 25 dari audit internal batch 21:
oracle satu submitter, GameFi mint/upgrade gratis + tournament
operator-arbitrary + lootbox secret opsional, stablecoin/lending
liquidation sita-seluruh + tanpa bad debt + health f64 + pause
bekukan exit. Tanpa fee dinamis (dicoret Zahran), tanpa
QRIS/payment, testnet/VPS tetap OFF, `zahran-2-chain` tidak
disentuh, arsitektur tidak berubah. GameFi rules masih keputusan
Zahran: parameter di bawah default konservatif terdokumentasi,
tidak ada reward yang diinvent.

## 1. Oracle: quorum minimum 3 submitter distinct

- Median hanya jadi harga efektif bila **>= 3 oracle distinct**
  punya submission **fresh** (`ORACLE_MIN_SUBMITTERS`, default 3).
  1–2 submitter = tidak ada harga (error quorum eksplisit), sama
  seperti feed stale; submission stale tidak pernah dihitung ke
  quorum. Submission di-key per oracle, resubmit tidak menggelembungkan
  hitungan.
- Produksi (`NUSA_NETWORK=mainnet|testnet` / `NUSA_PRODUCTION=true|1`)
  **floor 3**: `ORACLE_MIN_SUBMITTERS` di bawah 3 di-clamp naik.
  Di luar produksi nilai eksplisit lebih rendah dihormati (dev lokal).
- **Operator bukan auto-oracle di produksi**: `ORACLE_ADDRESSES`
  kosong di produksi = tidak ada oracle (fail closed). Fallback
  operator lama hanya untuk dev non-produksi.
- Dev seed `NUSA_PRICE_USD`/`ORACLE_ALLOW_ENV_PRICE` **mati di
  produksi** (dia bypass quorum by construction).
- `GET /oracle/price` kini melaporkan `min_submitters`,
  `quorum_met`; `price_usd` null dan `stale=true` di bawah quorum.
- Parameter oracle terikat **consensus config hash** (batch 22):
  `oracle_min_submitters`, effective `oracle_addresses` (sudah
  mengkodekan aturan fail-closed produksi), `oracle_stale_secs`,
  `oracle_max_deviation_pct`. Node yang beda pendapat soal siapa
  boleh set harga divergen di handshake, bukan saat liquidation.
- Acceptance scripts phase 4/5/6 diperbarui submit dari 3 identitas
  distinct; seed test stablecoin/lending jadi 3 oracle.

Batas jujur: quorum 3 bukan desentralisasi oracle — 3 key yang
kolusi tetap bisa gerakkan median (deviation guard + slash evidence
tetap berlaku). Set oracle produksi harus >= 3 operator independen
sebelum testnet bernilai.

## 2. GameFi: mint/upgrade berizin + berbiaya, tournament bound, lootbox single draw

Parameter default konservatif (pending GameFi rules):

| Item | Biaya | Dibayar oleh | Ke |
|---|---|---|---|
| Mint Common/Uncommon/Rare/Epic/Legendary/Mythic | 1/2/5/10/25/**100 NUSA** | caller developer/operator | `system:gamefi:mint:{game_id}` |
| Upgrade | 0,001 NUSA per XP (500 XP = 1 level = 0,5 NUSA), cap 100.000 XP/call | owner NFT | `system:gamefi:upgrade:{game_id}` |

- Mint **semua rarity** (Mythic termasuk) wajib caller = developer
  game tersebut atau operator, game harus ada, caller yang
  signer-bound (`caller`/`developer`/`operator`, legacy owner-only
  tetap terikat owner=signer lalu wajib developer). Biaya dipotong
  dari caller sebelum NFT ada; recipient tidak pernah didebit
  diam-diam. Rarity tidak dikenal ditolak (dulu diam-diam Common).
- Upgrade owner-only (existing) + berbiaya seperti tabel; saldo
  kurang = XP/stat tidak berubah.
- Escrow mint/upgrade **terkunci, belum ada jalur withdraw** —
  cost sink sampai GameFi rules memutuskan treasury vs burn.
  Tidak ada reward baru yang diinvent.
- Tournament complete: winner wajib **registered entrant**
  turnamen itu, player+rank distinct rank persis 1..=n, winner
  tidak boleh operator yang menyelesaikan maupun developer game,
  total prize <= `prize_pool` yang diiklankan saat create **dan**
  <= escrow yang benar-benar terkumpul/terdanai. Escrow kurang =
  completion ditolak utuh (dulu cap parsial diam-diam). Operator
  tidak lagi bisa arahkan escrow ke alamat sembarang atau invent
  nominal prize saat completion.
  Batas jujur: belum ada proof hasil game on-chain; operator +
  akun alt terdaftar, atau kolusi operator/developer soal siapa
  "menang", masih mungkin sampai result proof nyata ada.
- Lootbox: `commitment` **wajib** saat open, `secret` **wajib +
  harus match commitment** saat claim. Dulu secret opsional =
  dua draw (claim pakai secret vs secret kosong, pilih yang lebih
  bagus setelah reveal). Sekarang tepat satu draw.
  Migrasi: purchase lama ber-commitment turunan publik hanya bisa
  claim dengan secret = string turunan
  `nusa-lootbox-commit:v1:{box_id}:{player}:{purchase_height}:{seq}`
  (preimage commitment-nya); jalur secret-kosong sudah ditutup.

## 3. Stablecoin + lending: liquidation partial, bad debt, health fixed-point, pause exit

Parameter: **close factor 50%** debt per liquidation, **bonus 5%**
(existing, sekarang benar-benar di-seize), full close hanya bila
underwater (nilai collateral < nilai debt).

- Stablecoin: repay target 50% debt (full bila underwater), seize
  collateral proporsional senilai repaid + 5%. Repay di-cap agar
  nilai seize tidak melebihi collateral; sisa yang tidak tertutup
  saat collateral habis ditulis sebagai **bad debt** tercatat
  (ledger protokol + per-posisi, persist di snapshot, expose di
  stats/position/response). Supply NUSD hanya turun sebesar NUSD
  yang benar-benar repaid/recovered — supply tak berbacking tetap
  terlihat, tidak hilang dari pembukuan. Jalur sistem tanpa NUSD
  recoverable dan tidak underwater: tidak ada seize (pakai jalur
  liquidator), bukan sita gratis.
- Lending: sama, per debt-asset; seize proporsional lintas
  collateral asset. Collateral habis + debt sisa (asset apa pun) =
  sisa ditulis ke **`bad_debt` per pool** (snapshot-persisted,
  expose di pool response), borrow shares dikurangi proporsional.
- Health keputusan **fixed-point bps** (`health_bps` stablecoin,
  `health_bps_internal` lending): nilai USD integer e9, collateral
  factor/threshold dalam bps. f64 health tinggal display.
  Borrow/withdraw-collateral/liquidate/burn-partial semua mutuskan
  di bps.
- Pause: stablecoin pause hanya blokir mint + rebalance; **burn
  (repay/exit) dan liquidation tetap terbuka**. Lending kini punya
  pause operator (`POST /lending/pause|unpause`, signer+role
  operator, state persist di snapshot) yang blokir
  supply/borrow/deposit-collateral/flash-loan/create-pool;
  **repay/withdraw/withdraw-collateral/liquidate tetap terbuka**.

Batas jujur: bad debt dicatat, bukan ditutup — belum ada mekanisme
cover (insurance fund/auction/redemption pasar) dan peg NUSD tetap
bergantung oracle quorum + collateral, bukan jaminan $1. Liquidation
partial bisa perlu beberapa kali sampai health pulih; bonus 5%
tiap kali adalah biaya borrower, sesuai desain close-factor umum.

## Verifikasi

- Rust workspace: **619 passed / 0 failed / 9 ignored**
  (173 lib + 408 bin + 19 zkvm_prove + 10 pq-ffi + 2 pq CLI +
  7 nusa-vm). Termasuk test baru quorum oracle (1–2 submitter
  ditolak, stale tidak dihitung, floor produksi), operator bukan
  auto-oracle produksi, Mythic mint berizin+berbiaya, tournament
  winner bound, lootbox single draw, liquidation plan partial +
  bad debt stablecoin/lending, pause-allows-exit kedua protokol.
- JS: `wallet-app` self-test OK, `web-wallet` test OK (fail 0).
- Python: acceptance phase 4/5/6 `py_compile` OK (submit oracle
  kini 3 identitas distinct; acceptance live tidak dijalankan di
  batch ini), `scripts/test_pq_defaults.py` +
  `scripts/test_compose_sidecar.py` OK. `l3-ai/tests` tidak bisa
  jalan di host ini: PyNaCl/cryptography tidak terinstall
  (pre-existing, client oracle tidak berubah).
- Secret scan diff (termasuk file baru): 0 temuan nyata
  (hanya string fixture test lootbox secret).

## Sisa keputusan Zahran

GameFi rules final (biaya mint/upgrade, escrow mint/upgrade jadi
treasury atau burn, result proof tournament, reward/achievement);
set oracle produksi >= 3 independen; mekanisme cover bad debt;
alokasi/vesting dev fund; UBI provider; bridge withdraw/vault;
EVM vs WASM-only; testnet publik multi-mesin; external audit.
