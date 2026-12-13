# Phase 2 — persistence, real balance effects, governance, RPC hardening

12 Desember 2026. Di atas fondasi `cdf0ff82`. Scope: state modul DeFi/token
persisten + efek saldo nyata, governance jalan end-to-end, hardening RPC.
Di luar scope (fase 3+): P2P/konsensus beneran, privacy/zkVM nyata,
autentikasi tanda tangan per-akun.

## Persistence

Tabel baru (migrasi otomatis saat startup di `WorldState::new()`):

- `module_state(module TEXT PK, state JSONB, updated_at TIMESTAMPTZ)` —
  snapshot JSON berversi `{"v":1,...}` per modul: `token`, `marketplace`,
  `dex`, `lending`, `stablecoin`, `bridge`, `rollups`, `gamefi`.
  Server me-restore semua snapshot saat start (`load_module_states`) dan
  men-snapshot ulang setelah setiap request HTTP (`persist_module_states`),
  jadi state yang dihasilkan request yang selesai tidak hilang saat restart.
- `governance_proposals` + `governance_votes` (UNIQUE(proposal_id, voter)).

Escrow account (saldo nyata di tabel `accounts`, tidak bisa jadi target tx
karena bukan alamat bech32): `system:dex:{pool_id}`,
`system:lending:{asset}`, `system:stablecoin:collateral`,
`system:marketplace:escrow`, `system:marketplace:fees`,
`system:bridge:locked`, `system:rollup:{rollup_id}`,
`system:gamefi:staking:{pool_id}`, `system:gamefi:rewards`,
`system:gamefi:tournament:{id}`, `system:governance:treasury`,
`system:dev-fund`, `system:ubi-pool` (dua terakhir rename dari `0x...`).

## Efek saldo nyata (native NUSA, base unit; 1 NUSA = 1e12 unit)

Pola semua modul: validasi/hitung dulu → `transfer_balance` (atomik di
Postgres, cek saldo) → mutasi ledger. Gagal transfer = state tidak berubah.

- **Token/NFT**: ledger token persisten (shadow ledger mirror core token);
  transfer cek saldo; create duplikat ditolak (dulu menimpa ledger).
- **Marketplace**: buy benar-benar mendebit buyer sebesar harga (seller
  harga−fee 2,5%, fee ke `system:marketplace:fees`); bid di-escrow penuh,
  outbid refund; end auction bayar seller dari escrow. Royalti kreator
  belum dibayar (metadata saja).
- **DEX**: add/remove liquidity dan swap menggerakkan leg native lewat
  escrow pool; remove liquidity sekarang verifikasi kepemilikan shares.
  Leg non-native masih ledger reserve pool (belum terhubung TokenRegistry).
- **Lending**: supply/collateral debit ke escrow, borrow kredit dari escrow
  (gagal kalau escrow kurang — tidak minting), repay debit, liquidate
  membayar porsi NUSA ke liquidator, flash loan escrow→user→escrow+fee.
  Aset non-NUSA ledger saja; harga antar-aset 1:1 (belum ada oracle);
  APY ditampilkan, belum terakru.
- **Stablecoin**: mint mendebit collateral ke escrow, burn mengkredit
  kembali, liquidate memindahkan collateral sitaan. Cap supply diskalakan
  ke base unit (1M NUSD/user, 100M total). Harga: env `NUSA_PRICE_USD`
  kalau diset jadi oracle dan harga caller diabaikan (env rusak = fail
  closed); kalau tidak diset, harga caller dalam batas 0,01–100.
  NUSD masih ledger internal modul, bukan token TokenRegistry.
- **Bridge**: lock mendebit ke escrow, burn/unlock mengkredit dari escrow
  (partial unlock bisa). `mint_wrapped` masih trusted-operator: signature
  hanya dicek non-kosong ≥ min_validators, belum verifikasi kriptografi.
- **Rollups**: bridge deposit debit ke escrow rollup, withdraw kredit
  dibatasi deposit tercatat per alamat. Tx/batch/proof L2 masih bookkeeping
  (proof = non-empty check), belum settlement ke L1.
- **GameFi**: stake debit ke escrow pool, claim reward dibayar dari escrow
  (dibatasi saldo escrow), buy NFT buyer→seller nyata, reward player dari
  escrow `system:gamefi:rewards` (route baru `POST /gamefi/rewards/fund`
  untuk mendanainya; unfunded = gagal, tidak minting), entry fee turnamen
  di-escrow dan hadiah dibayar dari situ. Lootbox hanya item NFT, harga
  tidak ditagih; belum ada unstake.

## Governance

- SQL parameterized penuh via sqlx (nol `format!` SQL; dulu injection).
- Model escrow: create proposal dengan amount>0 mentransfer
  proposer → `system:governance:treasury` sebelum insert; execute membayar
  treasury → recipient; reject/cancel refund ke proposer. Transisi status
  claim-then-pay mencegah double-pay.
- Vote 1 akun 1 suara, UNIQUE mencegah double-vote. Belum ada bobot
  stake/snapshot (sybil caveat — dev/testnet).
- Env: `GOVERNANCE_MIN_PROPOSER_BALANCE` (default 1 NUSA, dulu hardcoded
  100), `GOVERNANCE_QUORUM` (default 1). Alamat wajib `nusa1...`.
  `voting_period_days: 0` = bisa langsung execute setelah mayoritas+quorum
  (mode dev).

## RPC hardening

- Bind default `127.0.0.1:8545` (env `RPC_BIND`/`RPC_PORT` untuk melebar).
- `TRUSTED_RPC` default sekarang `false` (dulu `true`): `nusa_sendTx`
  nonaktif kecuali eksplisit diaktifkan; pakai `nusa_sendRawTx`.
- `RPC_API_KEY` opsional: kalau diset, semua POST wajib header
  `x-api-key`. Penting: endpoint modul belum punya autentikasi
  tanda tangan per-akun — siapa pun yang bisa menjangkau RPC bisa
  mendebit alamat yang disebut di request. Jangan expose RPC ke publik
  tanpa API key + firewall; auth per-akun masuk fase berikutnya.
- `docker-compose.yml`: password Postgres/Grafana hardcoded dihapus,
  jadi `${POSTGRES_PASSWORD:?...}` / `${GRAFANA_ADMIN_PASSWORD:?...}`;
  lihat `.env.example`. Di dalam container `RPC_BIND=0.0.0.0` (port
  diterbitkan compose) — pasangkan dengan `RPC_API_KEY`.

## Bukti acceptance (12 Des 2026, Postgres fresh, sandbox lokal)

`cargo test`: **70 passed, 0 failed** (16 lib + 54 bin; fondasi 37,
+33 test baru snapshot/balance/governance-state). `cargo build`: sukses.

E2E dengan `RPC_API_KEY` aktif (POST tanpa key → 401), faucet 10 NUSA × 3
akun, semua PASS: token create+transfer (B=2000 TEST); DEX add liquidity
debit A 2 NUSA, swap TEST→NUSA kredit B 181.322.178.776 unit; stablecoin
mint debit A 1 NUSA; lending supply/collateral debit, borrow kredit 0,5
NUSA; marketplace buy buyer −1 NUSA, seller +0,975, owner pindah;
governance escrow −1 NUSA dari proposer, vote, execute, recipient +1 NUSA;
bridge lock −0,1; rollup deposit −0,1; gamefi fund+reward +0,1 ke player.

Restart node di DB sama: 8/8 module state ter-restore, saldo + state token/
DEX/stablecoin/lending/marketplace/governance(executed)/bridge/rollup/
gamefi utuh persis; tx bertanda tangan masuk blok #1 dengan prev_hash =
hash genesis (regresi fondasi OK).

Cara jalanin: butuh Postgres + `DATABASE_URL`, lalu
`GO_EVENT_URL=off FAUCET_ENABLED=true FAUCET_COOLDOWN_SECS=0 RPC_API_KEY=<key> ./target/debug/nusa-node`,
danai akun via `nusa_faucet`, lalu panggil endpoint modul dengan header
`x-api-key`.

## Sisa untuk fase 3

P2P + konsensus beneran (TurboBFT masih yatim), privacy/zkVM nyata
(masih stub), autentikasi tanda tangan per-akun untuk endpoint modul,
leg non-native DEX/lending terhubung TokenRegistry, NUSD jadi token
beneran, oracle harga, verifikasi validator bridge, settlement rollup,
royalti marketplace, wallet/explorer.
