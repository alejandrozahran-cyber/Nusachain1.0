# Batch 68 — Shielded escrow coverage + oracle/private-contract restore invariants (22 Des 2026)

Menutup sisa batch 65 #5 (oracle/privacy/private-contract
belum diaudit sedalam modul escrow).

## Shielded pool (`src/rpc/privacy.rs`, `src/rpc/server.rs`)

- `restore_with_escrow_balance`: kewajiban snapshot =
  (leaves − nullifiers) × denomination (deposit mendebit
  escrow sebelum leaf ada, withdraw membayar dari escrow
  atomik dengan nullifier) harus <= saldo aktual
  `system:shielded-pool`, dicek sebelum state live disentuh
  di kedua jalur produksi (boot + rollback/state-sync).
  Leaf fantom tidak bisa lagi withdraw escrow deposan lain.
- Nullifiers > leaves ditolak (pool nyata tidak bisa),
  denomination > MAX_SUPPLY ditolak.
- `restore()` lama tetap ada sebagai varian ledger-unchecked
  untuk tes/lokal, terdokumentasi; jalur produksi tidak
  memakainya. `escrow_obligation()` diekspos untuk reporting.

## Oracle (`src/rpc/oracle.rs`)

Restore sebelumnya: kunci aset alias yang ternormalisasi sama
(`NUSA` vs `0xTOKEN_NUSA`) saling menimpa diam-diam, kunci
oracle/timestamp tidak divalidasi, deviation/pending tidak
dicek binding-nya, ukuran snapshot tanpa cap. Kini:

- Kolisi alias setelah normalisasi ditolak; kunci oracle
  kosong/system/>128 ditolak; timestamp negatif ditolak
  (freshness TIDAK dicek — boot restore sah membawa observasi
  stale, difilter saat read).
- Deviation: harga/median/deviation valid, `evidence_id`
  harus sama dengan hash deterministik record (id palsu
  memutus binding dedupe slash), duplikat ditolak.
- Pending deviation: key (asset, oracle) harus sama dengan
  entry-nya (corroboration tidak bisa menyamar oracle lain).
- Cap: 256 aset, 256 oracle/aset, 10.000 deviation.

## Private contracts (`src/rpc/private_contract.rs`)

Restore sudah ketat (id unik, field element, hash/auth
binding); yang belum: cap ukuran. Blob/wrapped-key kini
maks 256 KiB (deploy datang sebagai module op dengan body
cap 256 KiB — blob lebih besar hanya bisa dari snapshot
tamper), registry maks 10.000 kontrak, nullifier maks
1.000.000 (bound komputasi state-root saat restore). Modul
ini tidak memegang escrow native, jadi tidak ada cek
coverage ledger yang derivable.

Tes baru: `batch68_restore_escrow_coverage_and_nullifier_bound`,
`batch68_restore_rejects_alias_collision_and_forged_evidence`.

`cargo test --workspace --locked`: **785 passed / 0 failed /
15 ignored** (782 batch 67 + 3 baru terhitung lib/bin).
