# Batch 6 — stub tersisa diperbaiki nyata (21 Des 2026)

Arahan Zahran: semua terimplementasi + terintegrasi, tidak ada kode
nganggur. Delapan stub audit v2 (D) ditangani; GameFi achievement
tetap menunggu aturan Zahran (pembuat, kriteria unlock, sumber reward).

## Selesai
1. **Contract call** (`src/core/contract.rs`, server deploy/call):
   deploy validasi magic WASM + compile wasmtime + entrypoint wajib;
   call eksekusi nyata `WasmVM::execute_code_with_fuel`, return bytes
   asli. Params non-kosong/method tak dikenal/shadowed ditolak typed
   (ABI zero-param jujur). Registry masih in-memory (gap lama).
2. **Upgrade** (`src/core/upgrade.rs`): semver monotonic + schema naik,
   otorisasi Ed25519 admin atas payload terikat from/to/schema/checksum,
   guard checksum state, migrasi gagal = rollback penuh. Belum ter-wire
   ke node startup (keputusan: sumber admin pubkey + persistensi).
3. **AES** (`src/crypto/aes.rs`): XOR demo → AES-256-GCM, scrypt
   mirror kms/wallet-app, nonce+salt acak, header AAD, tamper ditolak.
4. **Privacy legacy 501**: permukaan `/privacy/*` (XOR + proof palsu)
   dihapus — tidak bisa dipetakan jujur ke shielded pool
   fixed-denomination. Shielded pool satu-satunya permukaan privasi,
   tetap OFF default. Route lama sekarang 404.
5. **zkvm compress 501**: `POST /zkvm/compress` batch-prove 2–5
   eksekusi v1 jadi satu STARK Winterfell agregat;
   `POST /zkvm/compress/verify` verifikasi tanpa percaya compressor.
   Bukan block compression / rekursi proof lama (didokumentasikan).
6. **Flashloan** (`src/rpc/lending.rs`): callback borrower terdaftar,
   invariant repay amount+fee atomik (under/no-repay/error = revert
   penuh), reentrancy guard, fee ceil bps exact ke supplier index.
   Callback eksternal via WASM host imports belum ada (keputusan
   arsitektur); registry callback in-process, tidak tereplikasi.
7. **mint_wrapped** (`src/rpc/bridge.rs`): kredit WNUSA nyata
   reserve→recipient, invariant outstanding == backing fail-closed,
   burn WNUSA sebelum unlock native, double-mint ditolak, simbol
   WNUSA reserved di TokenRegistry.
8. **Auditor L3** (`l3-ai/src/auditor.py`): 3 regex → rule engine
   NUSA000–016 + WAT 101/102 (reentrancy, unchecked call, access
   control, tx.origin, delegatecall, selfdestruct, randomness,
   arithmetic, initializer, rug/centralization), corpus 33 tes
   vulnerable+safe, confidence coverage-derived, fail-closed.

## Tes
Lihat commit message / laporan batch: cargo workspace + Python l3-ai.
