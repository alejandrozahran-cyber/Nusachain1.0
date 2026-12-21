# Batch 30 — Governance anti-Sybil + parameter terikat config hash (21 Des 2026)

Audit batch 21: governance 1-akun-1-vote, quorum default 1,
voting 0 hari execute seketika, legitimasi Sybil-gratis.
Parameter governance final tetap keputusan Direktur; batch
ini memasang default aman interim + binding, bukan
memutuskan parameter final.

## Perubahan

1. **Biaya Sybil voter**: vote wajib saldo minimum
   `GOVERNANCE_MIN_VOTER_BALANCE`, default **1 NUSA** di semua
   mode. Akun fresh/dust tidak bisa vote; biaya vote Sybil
   jadi linear terhadap dana yang harus dipegang tiap akun.
   `0` hanya opt-out dev; di produksi di-clamp naik ke 1 NUSA.
   Cek saldo deterministik (saldo = replicated state, sama di
   semua validator saat eksekusi op).
2. **Quorum floor produksi 3**: dev default tetap 1 (test/
   lokal), produksi default **dan** floor 3 —
   `GOVERNANCE_QUORUM` di bawah 3 di-clamp naik di produksi.
   Satu akun Sybil tidak bisa meloloskan proposal sendirian
   di jaringan produksi.
3. **Zero-period dilarang di produksi**:
   `voting_period_days=0` (execute seketika) ditolak di
   produksi; minimum 1 hari supaya voter lain sempat bereaksi
   sebelum escrow cair. Dev tetap boleh (gate test
   determinisme memakainya), bisa dimatikan via
   `GOVERNANCE_ALLOW_ZERO_PERIOD=0`.
4. **Binding config hash**: `governance_quorum` sekarang
   di-resolve persis seperti handler (floor produksi
   termasuk), ditambah `governance_min_voter_balance` dan
   `governance_zero_period_allowed` ke material
   `config_hash` handshake. Node beda parameter governance
   divergen di handshake, bukan halt state-hash belakangan.
   Resolver murni (`resolve_quorum`,
   `resolve_min_voter_balance`, `resolve_zero_period_allowed`)
   dipakai bersama handler + config hash, tidak ada duplikasi
   parsing yang bisa drift.

## Batas jujur

Masih 1-akun-1-vote tanpa stake-weighting/snapshot: penyerang
berdana besar bisa memecah saldo ke banyak akun ≥1 NUSA.
Ini menaikkan biaya Sybil dari nol menjadi linear, bukan
menyelesaikannya. Stake-weighted snapshot voting + parameter
final (quorum, min balance, periode) = keputusan Direktur
sebelum nilai riil bergantung pada governance.

## Test

Baru: resolver production floors (quorum/min-balance/
zero-period, clamp + invalid), Sybil voter saldo 0 dan dust
ditolak, voter berdana diterima tally tepat sekali. Test
config-hash batch 22 diperbarui: hash produksi kini sah
berbeda dari dev (default governance produksi lebih ketat),
clamp produksi ternormalisasi ke hash produksi.

Workspace: **659 passed / 0 failed / 9 ignored**.
