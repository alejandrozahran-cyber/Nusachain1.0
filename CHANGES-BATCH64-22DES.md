# Batch 64 — Restore invariants bridge/stablecoin/token/lending + cap validity proof (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan. Melanjutkan batch 59 (DEX/marketplace) ke modul
tersisa: snapshot korup/fantom kini ditolak sebelum state
live disentuh di bridge, stablecoin, token, dan lending —
termasuk cek escrow-vs-ledger di titik restore, karena data
itu memang tersedia di semua jalur restore produksi (boot,
rollback spekulatif/savepoint, state-sync import: token
registry direstore sebelum modul lain dan saldo akun sudah
final/ter-rollback; cache akun diinvalidasi saat rollback).

## Token (`src/rpc/token.rs`)

Sudah ada sebelumnya: balances sum == total_supply, approval
NFT menunjuk token ada + delegator/delegatee valid, operator
unik. Ditambah:

- Binding alamat↔simbol: ERC20 harus `0xTOKEN_{symbol}`,
  ERC721 `0xNFT_{symbol}` (persis derivasi jalur create);
  simbol reserved (NUSD/NUSA/WNUSA/USDC/USDT/WETH) hanya
  bentuk kanonis — token bayangan/counterfeit case-variant
  ditolak, resolusi modul tidak bisa memilih token salah.
- Allowance tidak boleh ada di token reserved dan tidak boleh
  mendelegasikan dari akun `system:`/zero supply-holder
  (jalur live `check_allowance_path_allowed` melarangnya;
  snapshot yang membawanya adalah delegasi fantom atas saldo
  escrow/reserve).
- Owner NFT tidak boleh kosong. Tidak ada counter ID di
  registry (alamat dari simbol, token_id dipilih user dan
  mint duplikat ditolak), jadi tidak ada collide pasca-restore.

## Bridge (`src/rpc/bridge.rs`)

- Koherensi internal: key == tx.id; Locked = locked penuh
  tanpa wrapped; Minted = token NUSA + wrapped ada +
  0 < locked ≤ amount; status lain tanpa locked/wrapped
  (jalur burn mengunci ke wrapped entry, bukan status, jadi
  ini menutup unlock dari tx Completed/Failed fantom);
  locked/wrapped tidak menunjuk tx tak ada; claim id replay
  set tidak kosong/duplikat; withdrawal hanya bentuk jalur
  live (aset kanonis, penerima EVM, status pending);
  outflow hanya NUSA/USDC/USDT/WETH; committee tidak
  kosong/duplikat dan 1 ≤ min_validators ≤ ukuran committee
  (otorisasi tetap dari env operator/validator, bukan list
  ini); total_volume ≥ volume locked/minted.
- Cross-ledger: total locked ≤ saldo escrow
  `system:bridge:locked`; WNUSA outstanding (cap − reserve)
  == backing minted persis, dan backing > 0 tanpa token
  WNUSA ditolak (mint bookkeeping-only lama kini gagal
  tertutup di restore, bukan hanya di burn); decimals/supply
  WNUSA + aset kanonis harus kanonis; circulating
  USDC/USDT/WETH ≤ deposit Completed − withdrawal tercatat
  (transfer nyasar ke reserve hanya menurunkan circulating,
  jadi arah ketidaksamaan ini aman), net negatif ditolak.

## Stablecoin (`src/rpc/stablecoin.rs`)

- `bad_debt` per posisi kini benar-benar ditulis ke snapshot
  (sebelumnya dibaca saat restore tapi tidak pernah ditulis,
  jadi hilang diam-diam tiap restart). Snapshot lama tanpa
  field itu tetap restore (sum posisi boleh tertinggal dari
  total protokol, tidak boleh melebihi).
- Internal: max_supply_cap == cap tetap, total_supply ==
  nusd_supply ≤ cap; target_price == 1, current_price dan
  collateral_ratio dalam rentang jalur live (ratio di bawah
  base 150% akan mint NUSD tak berbacking; cap dinaikkan akan
  mint melewati reserve); liquidation_threshold (1, 1.5];
  posisi key == user non-system, collateral_asset ternormalisasi
  (holder escrow tidak bisa digeser ke akun lain), mirror
  native/non-native eksak, utang tanpa collateral ditolak,
  minted ≤ cap per user, nusa_reserves == sum collateral
  native, minted + bad_debt ≤ supply (selisihnya ekspansi
  rebalance di akun rebalance).
- Cross-ledger: escrow native ≥ reserves; escrow holder tiap
  aset collateral token ≥ total collateral aset itu; bila
  token NUSD ada, decimals/supply kanonis dan circulating ==
  ledger supply persis (invariant yang sama dengan rebalance).
  Token NUSD tidak ada = snapshot legacy pra-token: jalur
  migrasi yang memang didesain (kredit posisi dari reserve
  baru saat pertama dipakai) tetap jalan, dibatasi invariant
  internal di atas.

## Lending (`src/rpc/lending.rs`)

- Parse/validasi dipisah dari swap. Cek escrow hanya di
  `restore()` publik; revert flash-loan memakai
  `restore_inner` karena saldo escrow token direstore dari
  snapshot-nya sendiri SETELAH lending di jalur itu — di
  titik itu saldo memang sah sedang mid-revert dan tidak
  boleh menggagalkan revert. Invariant internal tetap berlaku
  di kedua jalur.
- Internal: key pool kanonis + embedded asset cocok (key
  non-kanonis sebelumnya menimpa pool lain diam-diam);
  collateral_factor (0, 0.90], APY [0, 22] (borrow = 2 +
  utilization×20, supply ≤ borrow), utilization [0,1];
  params threshold (1,2], bonus/fee [0,1]; posisi user nyata,
  semua entri aset posisi menunjuk pool yang ada (collateral
  fantom di pool tak ada tidak bisa menggelembungkan borrow
  power); per pool sum supplied/borrowed posisi ≤ total pool
  dan sum shares ≤ total shares pool (+1 toleransi
  floor-rounding per holder untuk snapshot legacy yang
  shares-nya diturunkan saat restore).
- Cross-ledger: escrow collateral per aset ≥ total collateral
  posisi; escrow pool ≥ (total_supplied − total_borrowed) −
  bad_debt − 2. Turunannya: akrual bunga menggerakkan diff
  ledger dan kas bersama kecuali potongan reserve-factor
  (hanya menurunkan diff) dan write-off bad debt (menaikkan
  diff tanpa kas), jadi kewajiban kas persis diff − bad_debt
  modulo rounding share/index ≤ 2 unit.

## Cap ukuran proof

- Validity proof rollup: cap eksplisit
  `MAX_VALIDITY_PROOF_BYTES` = 512 KiB =
  `zkvm_real::MAX_STARK_PROOF_BYTES` (batas verifier itu
  sendiri; STARK asli jauh di atas cap fraud 64 KiB, jadi cap
  fraud tidak dipakai di sini), dicek kosong + ukuran sebelum
  lock/verify/simpan, meniru pola fraud proof. Proof tersimpan
  di snapshot rollup juga dicap saat restore per tipe
  (optimistic 64 KiB, zk 512 KiB, sovereign tanpa proof).
- Pola sama di jalur submit lain: `proof_hex` zkvm
  verify/compress ditolak sebelum hex-decode mengalokasi;
  shielded withdraw dan private-contract call menolak proof
  > 512 KiB di pintu masuk. Semua verifier STARK memang sudah
  mencap 512 KiB di dalam; ini membuatnya eksplisit sebelum
  kerja berat. Batas body HTTP (default 2 MiB) tidak berubah.

## Tes

Baru, masing-masing membuktikan snapshot fantom ditolak +
state live utuh + snapshot valid tetap restore:

- `batch64_restore_rejects_phantom_tokens_and_allowances`
- `batch64_restore_rejects_phantom_bridge_state` (termasuk
  re-lock tx id restorasi tetap collide-proof)
- `batch64_restore_rejects_phantom_stablecoin_state`
- `batch64_restore_rejects_phantom_lending_state` (termasuk
  withdraw penuh setelah restore valid)
- `batch64_validity_proof_size_cap_boundary` (kosong, cap+1
  ditolak; tepat cap lolos gerbang ukuran; proof tersimpan
  di atas cap ditolak saat restore)

Dua tes lama disesuaikan: round-trip bridge kini restore ke
ledger yang sama (escrow + registry WNUSA yang sama), karena
restore ke ledger segar yang tidak cocok persis skenario
fantom yang sekarang ditolak; urutan restore produksi memang
menjamin ledger cocok. Tes drift ledger rebalance kini
mengharapkan penolakan di restore (lebih awal dari cek
accounting rebalance, yang tetap ada sebagai defense in
depth).

`cargo test --workspace --locked`: **775 passed / 0 failed /
15 ignored** (770 batch 63 + 5 baru). `.env`/compose tidak disentuh.

## Sisa jujur

- Restore modul tunggal ke ledger yang tidak cocok (mis.
  snapshot bridge saja ke node tanpa escrow/WNUSA-nya) kini
  ditolak — itu disengaja fail-closed; pemulihan parsial
  harus memulihkan modul + akun sebagai satu kesatuan.
  Snapshot lama dengan mint WNUSA bookkeeping-only (tanpa
  token) atau proof tersimpan di atas cap juga ditolak di
  restore dan butuh perbaikan snapshot manual operator.
- DEX/marketplace escrow-vs-ledger (sisa batch 59) belum
  dicek di restore: saldo escrow pool DEX per aset dan
  escrow marketplace hidup di WorldState/token registry yang
  sama, jadi polanya sekarang tersedia, tapi belum
  dikerjakan batch ini.
- GameFi/oracle/privacy/private-contract/wasm registry belum
  diaudit sedalam ini (privacy sudah punya validasi restore
  sendiri batch-batch sebelumnya; belum diverifikasi ulang
  di batch ini).
- Allowance ERC20 boleh melebihi saldo owner (semantik
  ERC-20 standar, transferFrom tetap cek saldo) — bukan
  fantom. Posisi lending supplied dust tanpa shares (sisa
  rounding withdraw) tetap bisa ada dalam batas total pool.
- State unchanged: testnet publik OFF, belum audit eksternal,
  gate 1–2 in-process saja, TPS finalized terukur ~149.
