# Batch 67 — GameFi escrow-vs-ledger restore (22 Des 2026)

Menutup sisa batch 65 #5 (GameFi): restore snapshot GameFi kini
memvalidasi kewajiban escrow terhadap ledger sebelum state live
disentuh, pola yang sama dengan DEX/marketplace batch 65.
`restore` menjadi async; kedua jalur produksi (boot
`load_module_states`, rollback spekulatif/state-sync via
`restore_module_states_from_snapshots`) sudah punya saldo akun
final/ter-rollback di titik itu.

## Kewajiban yang dicek (diturunkan dari jalur nilai)

- **Staking principal**: `total_staked == sum(stakers.amount)`
  dan saldo `system:gamefi:stake:{pool}` >= `total_staked`
  (stake mendebit sebelum bookkeeping, unstake membayar sebelum
  bookkeeping). APY > `MAX_GAMEFI_APY` dan staker
  kosong/system ditolak.
- **Turnamen aktif** (Open/InProgress): saldo
  `system:gamefi:tournament:{id}` >= `entry_fee × entrants`
  (join mendebit sebelum registrasi); entrant duplikat,
  melebihi `max_players`, alamat invalid, dan winners pada
  turnamen aktif ditolak. **Completed**: winners subset
  entrants terdaftar, distinct, rank persis 1..=n, total prize
  <= `prize_pool` (persis invariant `complete_tournament`).
- **Lootbox belum claim**: saldo pool
  `system:gamefi:lootbox:{box}` >= jumlah `price_paid` purchase
  belum claim per box; key==purchase_id, box harus ada,
  commitment hex sha256, `reveal_height == purchase_height+2`,
  unclaimed dengan `prize_paid != 0` ditolak.
- **Marketplace**: listing merujuk NFT yang ada; listing belum
  terjual seller-nya harus pemilik NFT saat ini.
- Key achievement kosong ditolak (batch 56 belum mencakup
  pending lootbox/achievement).

## Sisa jujur (tidak derivable dari snapshot)

Reward escrow staking tidak diwajibkan cover `pending_rewards`:
reward accrued sah bisa melebihi escrow (claim membayar
tercap, sisa tetap pending) — snapshot fantom pending_rewards
bisa menguras reward escrow yang didanai kemudian, dibatasi
saldo escrow itu sendiri. Mint/upgrade escrow dan rewards
escrow adalah sink terkunci/terdanai tanpa kewajiban
per-entitas tercatat, jadi tidak ada cek coverage yang bisa
diturunkan. Aturan GameFi tetap keputusan Founder.

Tes round-trip lama disesuaikan pola batch 65: restore ke
ledger yang memegang principal (restore ke ledger kosong
persis skenario fantom yang kini ditolak). Tes baru
`batch67_restore_rejects_phantom_escrow_obligations`:
phantom stake, total != sum, phantom/duplicate entrant,
phantom price_paid, reveal tamper — semua ditolak, state live
utuh, snapshot valid restore + unstake membayar principal.

`cargo test --workspace --locked`: **782 passed / 0 failed /
15 ignored** (781 batch 66 + 1 baru).
