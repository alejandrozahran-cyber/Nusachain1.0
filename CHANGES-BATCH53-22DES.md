# Batch 53 — WASM caller import + params invalid error (22 Des 2026)

Tanpa anti-spam fee/QRIS, VPS/testnet tidak disentuh,
zahran-2-chain tidak disentuh, keputusan Founder tidak
diputuskan.

- **Import `nusa.caller_len` / `nusa.caller_read`** (bentuk sama
  seperti `input_len/read`): kontrak kini bisa membaca identitas
  caller untuk access control on-chain, bukan menebak dari
  calldata. Caller di-thread dari signer module-op yang sudah
  terverifikasi host (`x-nusa-signer` pada route
  `wasm/execute` + `wasm/call`, pola yang sama dengan deploy fee
  payer) melalui `WasmRpc::execute/call_contract_with_caller`,
  `ContractEngine::call/call_typed/call_typed_json_with_caller`,
  sampai `WasmVM::execute_code_with_storage_caller`. Caller
  tidak pernah diambil dari body/calldata (impersonation).
  Eksekusi tanpa caller terautentikasi (route lokal/read-only)
  melihat `caller_len = 0` — kontrak wajib memperlakukannya
  sebagai unauthenticated. Caller >256 byte / mengandung
  control char ditolak sebelum eksekusi.
- **Params invalid = error.** `execute_contract`/`call_contract`
  sebelumnya `unwrap_or_default()`: params hex/base64 rusak
  diam-diam menjadi calldata kosong dan kontrak tetap dieksekusi.
  Sekarang `decode_params` strict (hex `0x` opsional atau
  base64) dan error eksplisit.
- **Cap params 64 KiB** (`MAX_WASM_PARAMS_BYTES`) di layer RPC
  dan di VM (`execute_code_with_storage_caller`, semua jalur).
- Auditor L3 diperbarui: `caller_len/read` masuk daftar import
  dikenal + memory/CEI-safe, sesuai ground truth `src/vm/wasm.rs`.

Tes: `caller_imports_expose_threaded_signer_only` (len 0 tanpa
caller, signer ter-thread terbaca, caller invalid ditolak,
params cap), `batch53_params_invalid_is_error_not_empty`,
suite wasm/contract/lending relevan hijau, L3 82 passed.
Workspace penuh 752 passed / 0 failed / 13 ignored.

Sisa jujur: route lokal `v1/wasm/execute` + `v1/contract/call`
belum punya signer terautentikasi sehingga caller kosong di
sana (disengaja, bukan diisi dari body); flash-loan borrower
imports tidak mendapat caller (permukaan terpisah).
