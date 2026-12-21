# Batch 19 — 21 Desember 2026

Gap yang ditutup: contract deploy tidak tereplikasi konsensus.
Arsitektur tidak berubah (memakai pola module-log yang sudah ada);
testnet/watchdog/tunnel tetap OFF; cap suplai native 19.000.000 NUSA
tidak tersentuh; tidak ada item keputusan yang dikerjakan.

## Inspeksi awal

Tiga permukaan deploy:

1. `POST /wasm/deploy` + `/wasm/execute` (`WasmRpc`): registry
   (bytecode + commitment + host storage) persisten di `module_state`
   kunci `wasm-rpc-registry`, tapi kunci itu masuk
   `LOCAL_ONLY_MODULE_STATE_KEYS` (dikecualikan dari
   `module_state_hash`) dan path-nya tidak tereplikasi. Id kontrak
   `wasm_{counter}` bergantung riwayat lokal node → replika dengan
   registry awal berbeda menghasilkan id berbeda untuk payload sama.
2. `POST /v1/wasm/deploy`: bytecode di tabel `wasm_contracts`,
   storage node-local (`wasm-storage`, tetap dikecualikan dari hash).
3. `POST /v1/contract/*` (`ContractEngine`): registry file-backed di
   luar transaksi ambient DB — mereplikasi request-nya tidak akan
   mereplikasi state-nya secara atomik (rollback spekulatif tidak
   bisa menarik kembali tulisan file).

Jalur terkecil yang aman adalah (1): state-nya sudah berbentuk
snapshot `module_state` persis seperti modul tereplikasi lain.

## Yang dikerjakan

- `wasm/deploy` dan `wasm/execute` menjadi module op tereplikasi
  (exact-path; `wasm/call` read-only tetap lokal). Admission,
  gossip, proposal validation, nonce-claim, receipt, dan eksekusi
  deterministik memakai mesin module-log yang sama persis dengan
  token/dex/dll. `affected_modules_for_path` memetakan keduanya ke
  `wasm-rpc-registry`.
- Id kontrak deterministik dari payload:
  `wasm_{sha256("nusa-wasm-contract:v1" || len || code)}`.
  Deploy ulang bytecode identik idempoten (`already_deployed: true`,
  storage tidak direset, tidak ada perubahan state); id yang sama
  dengan bytecode berbeda (snapshot legacy hasil rekayasa / tabrakan
  hash) ditolak, tidak pernah menimpa. Id counter legacy (`wasm_5`)
  di snapshot lama tetap termuat dan bisa dieksekusi.
- `wasm-rpc-registry` dikeluarkan dari `LOCAL_ONLY_MODULE_STATE_KEYS`:
  registry sekarang terikat ke `module_state_hash` (prev/post hash di
  proposal, vote v3, block hash). Konsekuensi jujur: validator harus
  mulai dari registry yang identik (snapshot state-sync) — registry
  lokal warisan pra-batch-19 yang berbeda antar-node akan terdeteksi
  sebagai divergensi oleh prev-hash check, bukan diam-diam fork.
- Restore hook rollback kini memulihkan registry WASM dari snapshot
  pra-eksekusi: deploy/execute spekulatif yang di-rollback tidak
  meninggalkan efek di memori.
- Guard otorisasi diperketat, tidak dilonggarkan: field `deployer`
  (akun yang dikenai fee) wajib sama dengan signer op
  (`actor_for_path`), jadi proposer tidak bisa mereplikasi tagihan
  fee ke akun orang lain. Payload divalidasi + dicek duplikat
  sebelum fee dikenakan: payload invalid dan re-deploy idempoten
  tidak pernah dikenai fee. Dispatch loopback meneruskan signer op
  yang sudah terverifikasi (di belakang secret internal) agar
  fallback fee-payer berperilaku sama saat eksekusi tereplikasi
  seperti saat admission lokal.
- Admission konsensus untuk kedua path tidak lagi memegang
  execution lock sambil menunggu finalisasi (block execution
  membutuhkannya); mode mining/single-node tetap ter-guard lewat
  cabang replicated-path.
- Batas ukuran tidak berubah: bytecode cap 512 KiB dan fuel cap
  tetap. Catatan jujur: body module op dibatasi 256 KiB, jadi
  payload deploy tereplikasi efektif < 256 KiB (hex ≈ 127 KiB
  bytecode, base64 ≈ 191 KiB); deploy lebih besar ditolak
  deterministik di admission/verifikasi di semua node, bukan
  dieksekusi lokal diam-diam.

## Tes adversarial baru

- Dua replika independen menerapkan log yang sama (deploy +
  execute penyimpanan) → registry identik byte-per-byte,
  `module_state_hash` identik, id sama dengan turunan payload,
  dan restart (`load_persisted`) memulihkan registry yang sama.
- Payload ditamper setelah signing → verifikasi gagal, tidak ada
  yang ter-deploy.
- `deployer != signer` → op ditolak di verifikasi.
- Duplikat nonce baru → sukses idempoten, satu kontrak; replay
  persis (signer+nonce sama) → ditolak, tidak double-execute.
- Registry legacy `wasm_5` termuat; deploy baru hidup berdampingan.
- Hash: baris registry sekarang menggerakkan `module_state_hash`;
  baris `wasm-storage` (v1) tetap tidak.

## Sisa jujur

- `/v1/wasm/*` dan `/v1/contract/*` tetap lokal (alasan di atas);
  klien yang butuh replikasi memakai `/wasm/deploy|execute`.
- Deploy tereplikasi > ~191 KiB bytecode butuh menaikkan cap body
  module op (implikasi gossip/ukuran blok) — keputusan terpisah,
  tidak dilakukan diam-diam di batch ini.
- Bukti multi-mesin tetap butuh testnet (decision-gated, OFF).

## Verifikasi

`cargo test --workspace`: 586 passed, 0 failed (167 lib + 383 bin +
36 lainnya), exit 0. Secret-scan diff bersih.
