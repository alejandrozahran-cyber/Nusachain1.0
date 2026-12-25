# Batch 36 — Proof light-client HTTP + mirror op-savepoint (22 Des 2026)

Dua sisa batch 35 ditutup, plus dua gap fail-closed yang
ketemu di jalur yang sama. Tanpa anti-spam fee (dicoret
Founder): batasnya rate/size/concurrency saja.

## 1. Route proof Merkle light-client (read-only)

`GET /v1/state/proof?key=<canonical-key>` — key:
`scheme`, `validators`, `account/<addr>`, `module/<name>`,
`governance/proposal/<id>`, `governance/vote/<id>/<voter>`.

- Respons: `value_hex` (byte kanonik persis yang di-hash
  leaf: akun `balance|nonce|sequence`, module/governance/
  validators JSON kanonik, scheme
  `merkle-v1|chain_id=..|genesis=..`), `value_utf8` bila
  valid, `root`, `committed_root`, `height`, `tip_hash`,
  `state_hash_scheme`, `proof` (leaf_index/leaf_count/steps).
  Light client verifikasi value+proof terhadap root dari
  block header yang ia percaya; height/tip_hash hanya
  menunjukkan blok jangkarnya.
- **Fail-closed vs committed root**: proof hanya dilayani
  bila root state saat ini == `module_state_hash` di payload
  blok tip. State yang sudah bergerak melewati tip (eksekusi
  lokal antar-blok, divergensi) → `409`, bukan proof terhadap
  root tak ter-commit. Tip genesis / payload tanpa hash →
  `409`. Key absen di root ter-commit → `404`.
- Satu tree build untuk value+proof+root
  (`state_merkle_proof_with_value`): root dan proof tidak
  bisa terpisah oleh perubahan state di tengah, dan proof
  di-self-verify terhadap root-nya sebelum dikirim —
  gagal verifikasi = error internal, tidak pernah dilayani.
- Batas abuse: key ≤256 byte + allowlist prefix (`400`),
  semaphore khusus proof (default 2 konkuren, env
  `RPC_MAX_CONCURRENT_PROOFS`, maks 8) fail-fast `429`
  karena build proof O(state), cap value 64 KiB (`413`) —
  snapshot module utuh bisa megabyte dan tidak dilayani
  sebagai proof; akun/validators/governance/scheme kecil.
- GET read-only: tidak persist module state, tidak ambil
  local-mutation guard (jalur yang sama seperti
  `/module/state-hash`).

Batas jujur: proof per-request masih O(state) CPU di node
(entries + tree). Semaphore membatasi konkurensi, bukan
biaya per request; cache tree per-root adalah optimasi
berikutnya bila endpoint ini ramai — bukan syarat keamanan.

## 2. Mirror pending-op/WAL ke op-savepoint (non-ambient)

Snapshot op-savepoint memory/KV sekarang di stack bersama
`TxContext::op_snapshots`, bukan dimiliki handle
`OpSavepoint`, jadi mirror admission bisa mencatat ke
**setiap** snapshot yang akan di-restore rollback:
`persist_pending_op`, `delete_pending_ops`,
`save_consensus_wal` lewat satu helper
`mirror_to_snapshots` (ambient memory/KV + semua
op-savepoint terbuka, termasuk nested). Admission di tengah
op yang gagal tidak lagi ter-rollback di backend memori/KV —
semantiknya sekarang sama dengan tulis pool Postgres.
Insert ke snapshot menandai dirty, jadi setelah rollback KV
persist berikutnya menulisnya ke disk (terbukti lintas
restart di test).

Sekalian dua perbaikan di mekanisme yang sama:

- **`delete_pending_ops` mirror KV ambient hilang**: dulu
  hanya snapshot ambient memori yang di-update; rollback
  ambient KV membangkitkan lagi op yang sudah di-prune.
  Sekarang semua snapshot.
- **Drop-restore op-savepoint**: handle yang di-drop tanpa
  release/rollback (handler panic / future cancel / release
  KV gagal persist) me-restore snapshot pra-op secara
  sinkron — efek parsial op tidak pernah tertinggal live.
  Release/rollback ganda fail-closed (`snapshot already
  taken`), bukan menebak.

## 3. Row pending PG korup tidak lagi dibuang diam-diam

`load_pending_ops` (Postgres) dulu `filter_map(...ok())`:
op yang sudah di-ack tapi row-nya korup hilang senyap saat
recovery restart. Sekarang error eksplisit; caller recovery
me-log keras dan tidak me-recover apa pun, operator melihat
korupsinya alih-alih op yang misterius hilang.

## Test

Baru 7 (5 state lib, 2 server bin; state terhitung juga di
bin): mirror admission/prune/WAL memory + KV lintas restart,
nested savepoint + drop-restore, delete-ambient KV tidak
resurrect, proof-with-value verifikasi vs committed root +
tamper gagal + key absen, endpoint 200/404/409 (tanpa tip,
state melewati tip), batas 400/413/429.

Workspace: **686 passed / 0 failed / 9 ignored**
(674 batch 35 + test baru batch ini).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  head batch ini belum teramati saat tulis.
- Cache tree proof per-root belum (optimasi, bukan keamanan).
- Mirror ambient masih `try_lock`: bila lock ambient dipegang
  across call yang mirror (`with_db_unit` body), mirror
  ambient terlewat — mirror op-savepoint selalu jalan.
  Terdokumentasi di kode; menutupnya butuh redesign lock
  ambient, bukan batch ini.
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal.
