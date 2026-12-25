# Batch 29 — Route kontrak legacy fail-closed (21 Des 2026)

## Masalah (audit batch 21, sisa batch 23)

`/v1/wasm/deploy|execute` dan `/v1/contract/deploy|call`
memutasi state node-lokal yang **tidak tereplikasi** dan di
luar committed state hash. Di jaringan multi-validator,
route ini membuat saldo/storage divergen diam-diam antar
node. Batch 23 sudah menutup drain fee + label
`replicated:false`, tapi route-nya tetap hidup.

## Keputusan implementasi: fail-closed, bukan replikasi paksa

Jalur tereplikasi yang kanonis sudah ada sejak batch 19:
`POST /wasm/deploy` + `/wasm/execute` (content-addressed,
registry masuk state hash, rollback spekulatif terbukti).
Mereplikasi route v1 apa adanya tidak aman: VM v1
(`wasm_vm`) dan registry `v1/contract` (file-backed) tidak
ikut snapshot/restore rollback spekulatif, jadi deploy
spekulatif yang di-rollback akan menyisakan kontrak lokal —
divergensi baru. Daripada replikasi setengah, route mutasi
legacy sekarang **fail-closed**:

- `POST /v1/wasm/deploy`, `/v1/wasm/execute`,
  `/v1/contract/deploy`, `/v1/contract/call` → **410 Gone**
  dengan body jujur: `replicated:false` +
  `replicated_alternative: ["/wasm/deploy","/wasm/execute"]`.
- Opt-in eksplisit single-node dev:
  `NUSA_ALLOW_LOCAL_CONTRACT_ROUTES=1` (hanya `1/true/TRUE/yes`
  yang mengaktifkan; nilai lain/tidak diset = mati). Operator
  yang mengaktifkan menerima state-nya lokal-only.
- GET read-only legacy (`/v1/wasm/commit|list`,
  `/v1/contract/code|abi`) tetap hidup untuk inspeksi.
- Respons sukses saat opt-in sekarang konsisten membawa
  `replicated:false` (sebelumnya hanya deploy v1/wasm).
- `.env.example` mendokumentasikan gate ini.

## Test

Baru: `local_contract_routes_fail_closed_by_default` (parser
opt-in: None/kosong/0/false/sembarang = mati, 1/true = hidup).
Workspace: **657 passed / 0 failed / 9 ignored**.

## Sisa / belum

- Migrasi data kontrak v1 lama ke registry tereplikasi tidak
  dibangun (tidak ada data produksi; testnet OFF).
- `/wasm` tereplikasi masih tanpa caller identity/owner/
  payable/cross-contract/event (audit sedang) — batch lanjutan
  bila Direktur mau permukaan kontrak diperluas.
- Keputusan EVM vs WASM-only tetap milik Direktur.
