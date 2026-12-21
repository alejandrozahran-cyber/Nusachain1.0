# Batch 34 — Merkle root jadi committed state hash (22 Des 2026)

Scope dipilih dari dua kandidat: dirty-tracking mutasi
menyentuh semua situs mutasi `mem()` (risiko setengah jadi),
sedangkan Merkle-committed bisa selesai penuh + teruji dalam
satu batch. Dirty-tracking tetap sisa jujur di bawah.

## Perubahan

1. **`module_state_hash()` = Merkle root** (`0x` + root hex
   batch 28). Proposal, vote, block payload, snapshot, dan
   gate 1–3 sekarang commit ke root yang sama dengan yang
   dibuktikan inclusion proof — light client bisa verifikasi
   entry terhadap hash yang di-commit konsensus, bukan root
   sampingan. Input identik dengan hash lama: akun
   `balance|nonce|sequence`, module snapshot (selain
   local-only), validator set, governance proposal/vote.
   Nilai structured kini canonical JSON di kedua backend
   (sebelumnya `to_string()` di jalur Merkle).
2. **Binding scheme/chain/genesis**: leaf `scheme` =
   `merkle-v1|chain_id=…|genesis=…` di dalam tree, dan
   `state_hash_scheme=merkle-v1` di material `config_hash`
   (batch 22/30). Node pre-34 (hash full-scan lama) mismatch
   di hello handshake dan ditolak fail-closed sebelum bisa
   vote — bukan divergensi diam-diam. Root dari scheme/
   chain/genesis lain tidak bisa collide walau isi state sama.
3. **Postgres dapat Merkle root/proof beneran**: entry
   construction satu jalur kode bersama mem/KV dan PG
   (sebelumnya PG error jujur "not implemented"). Paritas
   PG↔KV untuk hash kini struktural, bukan dua implementasi.
4. **Snapshot versi 2**: export menulis `version: 2`; import
   menolak v1 eksplisit ("requires version 2, state-hash
   scheme merkle-v1; re-export from an upgraded node")
   alih-alih gagal sebagai hash mismatch membingungkan.
   `migrate_storage` ikut terlindungi lewat jalur import
   yang sama.
5. RPC `GET /module/state-hash`: `merkle_root_committed:
   true` + `state_hash_scheme`. Fungsi hash lama
   `compute_module_state_hash` dihapus (tidak ada kode mati);
   test order-independence-nya diganti ekuivalen Merkle.

## Upgrade terkoordinasi (konsekuensi jujur)

Ini perubahan consensus-breaking yang disengaja: semua
validator upgrade bersamaan. Block payload & snapshot
pre-34 membawa hash lama dan **tidak** bisa di-replay/
di-import di bawah scheme baru — chain dimulai dari genesis
atau snapshot v2 hasil export node yang sudah upgrade.
Aman dilakukan sekarang karena testnet publik masih OFF dan
belum ada chain publik yang hidup. Keputusan Founder yang
masih terbuka (block time, min stake, vesting, miner, UBI
provider, bridge withdraw, GameFi, EVM, testnet, audit)
tidak disentuh batch ini.

## Test

Baru 2: committed == root + proof module & scheme-leaf
verifikasi terhadap committed hash + scheme asing ditolak;
snapshot v2 round-trip mereproduksi root identik, v1
ditolak eksplisit. Test Merkle batch 28 diperbarui ke root
`0x…`. Satu test hash lama dihapus bersama fungsinya,
satu diganti ekuivalen Merkle.

Workspace: **664 passed / 0 failed / 9 ignored**
(662 batch 33 + 2 baru; test hash lama yang dihapus/
diganti saling menutup).

## Sisa / belum

- Dirty-tracking mutasi: persist KV masih scan encode
  O(state) CPU (disk sudah O(changed) sejak batch 28).
- Gate 1–2 multi-machine tetap belum terbukti (in-process
  saja); CI remote head batch ini belum teramati saat tulis.
- Proof endpoint RPC khusus light client (proof kini bisa
  diverifikasi terhadap committed hash, tapi belum ada
  route HTTP-nya).
