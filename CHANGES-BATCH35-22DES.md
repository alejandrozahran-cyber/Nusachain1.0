# Batch 35 — Dirty-tracking persist KV: encode O(changed) (22 Des 2026)

Persist KV tidak lagi scan encode O(state) CPU. Disk sudah
O(changed) sejak batch 28; sekarang encode+diff juga
O(changed). Ini sisa terakhir dari batch 28/34.

## Desain (struktural, bukan konvensi)

Semua collection `MemoryDb` jadi wrapper dirty-tracking
(`mod tracked` di `src/core/state.rs`): `TrackedMap`,
`TrackedSet`, `TrackedVec`, `TrackedCell` (counter
governance).

- Inner collection privat ke modul `tracked`; kode di
  `state.rs` tidak bisa menyentuhnya langsung.
- `Deref` hanya read (`get`/`iter`/`values`/`len`/index).
  Tidak ada `DerefMut`/`IndexMut`/`iter_mut` map/set: semua
  mutasi lewat metode yang menandai key dirty
  (`insert`/`remove`/`entry`/`get_mut`/`push`/`retain`/
  `clear`/`replace_all`/`drain_all`). `get_mut`/`entry`
  over-approx (tandai walau nilai tak berubah); persist
  bandingkan hash blob, disk write dilewati bila identik.
- Remove = tombstone di dirty set (dirty tapi absen =
  delete record). `clear`/`replace_all` tombstone semua key
  lama + tandai semua key baru, jadi snapshot import tidak
  bisa membangkitkan record basi saat reopen. Vec tandai
  `dirty_from` (indeks pertama berubah; retain dari indeks
  pertama terhapus karena indeks bergeser), persist encode
  `dirty_from..len` + hapus tail di disk.
- Clone membawa dirty set bersama data: rollback ambient
  tx / op savepoint memulihkan dirty set yang persis cocok
  dengan disk yang tak tersentuh (gate dipegang selama tx).
- Fail-closed full encode+diff (jalur lama, utuh) bila dirty
  set tidak bisa dipercaya: snapshot restore ke disk lain
  (`full_dirty`), migrasi format legacy `col/`, state hasil
  deserialize (flag `full` per collection), dan guard vec
  length-vs-disk tanpa dirty mark. Crash tetap reopen di
  batch atomik terakhir; format record di disk tidak berubah
  (kecuali pending_ops, di bawah).
- `last_persisted` kini hash BLAKE3 blob per
  collection/key, bukan blob penuh di RAM.
- Lock db dipegang selama encode+write+clear-dirty agar
  mutasi konkuren tidak kehilangan dirty mark; encode kini
  O(changed) jadi lock hanya selama batch write. Error
  write/encode: dirty + `last_persisted` utuh, persist
  berikutnya retry diff yang sama persis.

## Bug lama yang ketemu & diperbaiki

1. **Pending op membrick reopen KV**: `ModuleOp` punya
   `skip_serializing_if` pada field pq; bincode menulis
   dengan omission lalu gagal decode (EOF). Node KV dengan
   pending op tersimpan tidak bisa restart. Sekarang
   pending_ops di-encode JSON string seperti
   module_receipts (jalur full + dirty); decode fallback ke
   blob bincode lama (yang hanya pernah terbaca bila kedua
   field pq ada), selain itu fail-closed.
2. **WAL & pending op hilang di rollback KV**: mirror ke
   snapshot ambient hanya ada untuk backend Memory.
   Sekarang Kv juga; insert ke snapshot menandai dirty,
   jadi setelah rollback persist berikutnya menulisnya.

## Test

Baru 5: encode count (200 akun, ubah 1 → encode 1/write 1;
tanpa ubah → 0/0; mark over-approx → encode 1/write 0);
ekuivalensi dirty vs full (mutasi variatif: transfer,
module state, auth nonce, pending→receipt, WAL, governance
proposal+vote+counter, stake/unstake/process-unbonding
shrink; record di disk == `kv_encode_records` byte-per-byte,
full persist sesudahnya write 0, reopen hash identik);
rollback ambient + savepoint + WAL/pending survival lintas
restart; restore & import menghapus record basi lintas
restart; persist error mempertahankan dirty untuk retry.

Workspace: **674 passed / 0 failed / 9 ignored**
(664 batch 34 + 5 baru, terhitung di lib + bin).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  head batch ini belum teramati saat tulis.
- Proof endpoint RPC khusus light client belum ada.
- Mirror pending-op ke snapshot op-savepoint (non-ambient)
  belum: admission di tengah op yang gagal masih bisa
  ter-rollback di backend memori/KV (Postgres aman via pool).
  Admission normal terjadi sebelum eksekusi op.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal.
