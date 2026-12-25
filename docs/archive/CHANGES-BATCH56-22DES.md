# Batch 56 — GameFi ID uniqueness + restore invariants (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, aturan GameFi Founder tidak
diputuskan (ini murni keamanan ID/restore).

- **ID tidak lagi `len() + 1`:** semua ID sekuensial
  (game, NFT, tournament, guild, staking pool, lootbox,
  marketplace listing) kini memakai `next_id` yang melompati
  ID yang sudah ada. Sebelumnya restore snapshot dengan celah
  (mis. hanya `nft_game_1_2` tersisa, len=1) membuat mint
  berikutnya menimpa entitas lama beserta identitas escrow-nya.
- **Lock ditahan dari generate ID sampai insert:** sebelumnya
  lock dilepas di tengah, dua creator konkuren bisa memilih
  ID sama dan saling menimpa.
- **Restore invariants:** key map harus sama dengan ID
  internal entitas (game/NFT/tournament/guild/pool/lootbox/
  listing/player), snapshot mismatch ditolak sebelum state
  live disentuh; `total_games`/`total_players` tidak pernah
  di bawah populasi hasil restore.

Tes: gamefi module termasuk
`batch56_id_never_overwrites_after_gapped_restore`
(restore bercelah + counter 0 tidak menimpa `game_2`,
key/id mismatch ditolak dan state tidak berubah).
Workspace penuh di laporan batch.

Sisa jujur: ID tetap sekuensial yang bisa ditebak (bukan
rahasia); referensi silang yatim di snapshot (mis.
`nfts_owned` menunjuk NFT yang tidak ada) belum divalidasi.
