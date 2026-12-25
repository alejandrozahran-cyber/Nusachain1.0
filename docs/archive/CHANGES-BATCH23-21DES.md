# Batch 23 — Tutup Drain (21 Des 2026)

Menutup rekomendasi batch 23 dari audit internal batch 21
(`audit-nusachain1.0-21des-batch21.md`): UBI Sybil default,
`/v1/wasm/deploy` memotong fee korban, bridge burn tidak mengikat
pemilik WNUSA, dan atomicity per module-op tidak penuh. Tanpa fee
dinamis (dicoret Zahran), tanpa QRIS/payment, testnet/VPS tetap
OFF, `zahran-2-chain` tidak disentuh, arsitektur tidak berubah.

## 1. UBI: operator-verify wajib secara default

- `UBI_REQUIRE_OPERATOR_VERIFY` **default true**
  (`core::state::resolve_ubi_require_operator_verify`). Klaim dari
  akun belum terverifikasi ditolak walaupun membawa `proof_id`
  karangan berlabel worldid/gitcoin — tidak ada provider eksternal
  yang dicek di kode, jadi label itu bukan verifikasi.
- Hanya `false` eksplisit yang menghidupkan lagi self-verify
  legacy, dan hanya di luar produksi:
  `NUSA_NETWORK=mainnet|testnet` atau `NUSA_PRODUCTION=true|1`
  meng-clamp-nya kembali ke true (pola floor batch 22).
- Jalur operator tetap: `/ubi/verify` (role operator + signer
  binding) mendaftarkan identitas, lalu `/ubi/claim` membayar
  seperti sebelumnya (cooldown/pool guard tidak berubah).
- Resolusi yang sama diikat ke consensus config hash (handshake
  batch 22): default/`true` hash identik, opt-out dev mengubah
  hash, opt-out di produksi ternormalisasi ke default.
- **Keputusan provider masih pending Zahran** (World ID / Gitcoin
  Passport / registry operator). Sampai diputuskan dan
  diintegrasikan, sybil resistance = registry operator; ini
  dinyatakan di `TOKENOMICS.md` dan `.env.example`, bukan diklaim
  sebagai verifikasi biometrik/provider.

## 2. `/v1/wasm/deploy`: deployer terikat signer, fee setelah validasi

- `auth::actor_for_path` kini mengikat `deployer` ke signer
  terverifikasi untuk `v1/wasm/deploy` (seperti `wasm/deploy`
  batch 19), dan handler mengecek ulang via
  `resolve_deploy_payer`: payer selalu signer; `deployer` menamai
  orang lain → 403; fee > 0 tanpa signer → ditolak fail-closed.
  Korban tidak bisa lagi dipotong fee oleh penyerang.
- Validasi penuh **sebelum** fee: `WasmVM::preview_deploy`
  (size/magic, compile wasmtime, allowlist import `nusa.*`,
  collision, duplicate). Bytecode invalid dan re-deploy idempotent
  tidak pernah dicharge. `deploy_preview`/`deploy_contract` jalur
  replicated `/wasm/deploy` memakai validasi yang sama.
- Fee hanya diambil setelah validasi lolos; bila store/persist
  kemudian gagal, fee di-refund penuh
  (`refund_contract_deploy_fee`: kedua cut kembali +
  `total_ubi_funded` di-unbook) dan kontrak in-memory dicabut.
  Berlaku di kedua route deploy. `apply_contract_deploy_fee`
  sendiri juga refund bila bookkeeping tokenomics gagal.
- Route `/v1/wasm` tetap **local-only** (bukan module op
  tereplikasi) — tidak di-route ulang batch ini; respons kini
  menyatakan `"replicated": false` + `fee_charged`/
  `already_deployed` secara eksplisit, dan deploy tereplikasi
  adalah `POST /wasm/deploy`. Divergensi state lokal v1 tetap
  risiko yang diketahui, tapi tidak lagi bisa menguras saldo
  orang lain.

## 3. Bridge burn: `from_address` terikat threshold claim (v3)

- Payload claim naik ke `nusa-bridge-claim:v3`: field
  `from_address` (holder WNUSA yang didebit unlock) length-prefixed
  di antara recipient dan amount, ditandatangani semua co-signer.
  Signature terkumpul untuk satu holder tidak bisa di-replay
  dengan holder diganti orang lain.
- Mint dan external deposit tidak mendebit holder dan
  menandatangani string kosong. Signature v2 tidak lagi valid —
  committee harus re-sign v3 (pre-mainnet, testnet OFF).
  `bridge-relayer` (JS + test + README) dan
  `scripts/acceptance_phase5.py` (sebelumnya masih v1 basi)
  disinkronkan ke v3.

## 4. Savepoint per module-op

- `execute_module_ops_with_hook`: setelah nonce diklaim, handler
  tiap op berjalan di dalam savepoint
  (`WorldState::begin_op_savepoint` — PG `SAVEPOINT` di dalam
  ambient block tx; transaksi milik sendiri bila di luar blok;
  clone `MemoryDb` di backend in-memory).
- Receipt gagal (status ≥ 400, `error` terisi, atau
  `success:false`) me-rollback **semua** efek WorldState op itu:
  saldo, snapshot `module_state` (nullifier shielded, registry
  wasm/token/dll), stake, baris governance via WorldState.
  State handler in-memory di-reload via restore hook dari
  snapshot pasca-rollback (hook kini diteruskan dari speculative
  execution, producer apply, dan P2P apply).
- Nonce tetap terkonsumsi (savepoint dibuka setelah klaim):
  retry op yang sama = replay ditolak, bukan double-pay; retry
  nonce baru mengeksekusi ulang dari state hasil rollback dan
  membayar tepat sekali. Kegagalan savepoint/rollback sendiri
  meng-abort blok (fail-closed), bukan memfinalisasi receipt
  yang atomicity-nya tidak terjamin.
- Konsekuensi semantik: handler yang error-return-nya adalah
  perubahan state terminal harus return sukses. Governance
  execute yang tidak lolos kini return `success:true,
  executed:false, status:"rejected"` + refund escrow (sebelumnya
  `Err`, yang akan di-rollback savepoint sehingga proposal tak
  pernah terminal).
- Batas yang diketahui tetap: raw `pool()` query handler
  (governance) di luar ambient tx tidak ikut savepoint sampai
  migrasi ke `with_db_unit`; jalur lokal mining-mode tidak lewat
  `execute_module_ops` sehingga tidak dapat savepoint per op
  (refund fee deploy di handler tetap berlaku di sana).

## Test

Test adversarial baru (6):

- `batch23_ubi_self_verify_rejected_by_default_operator_path_works`
  — resolusi default/opt-out/production-clamp; `proof_id` karangan
  ditolak, pool utuh, akun tak terdaftar; jalur operator verify
  lalu claim berhasil.
- `batch23_deploy_payer_is_signer_victim_cannot_be_charged` —
  deployer=korban ditolak dengan/tanpa signer; fee tanpa signer
  ditolak; signer membayar.
- `batch23_preview_deploy_validates_before_fee` — bytecode
  invalid/uncompilable ditolak di preview, preview tidak
  menyimpan, duplicate terdeteksi.
- `batch23_deploy_fee_refund_restores_balances_and_bookkeeping`.
- `batch23_burn_unlock_holder_swap_after_signatures_rejected` —
  signature untuk holder A, `from_address` diganti victim B yang
  juga memegang WNUSA → ditolak signature, tidak ada yang
  bergerak, claim tidak terkonsumsi; holder asli unlock berhasil.
- `batch23_failed_op_savepoint_rolls_back_all_effects_no_double_pay`
  — handler dua transfer + tulis registry/nullifier + mutasi
  in-memory lalu error: semua rollback, nonce terkonsumsi, retry
  op sama tidak menjalankan handler lagi, retry nonce baru
  membayar tepat sekali.

Hasil: `cargo test --workspace --locked` **603 passed / 0
failed / 9 ignored** (593 batch 22 + 6 test baru; 4 di antaranya terhitung di lib+bin). Relayer:
`node --test bridge-relayer/test.mjs` 3 passed.

## Sisa / keputusan Zahran

- Provider verifikasi UBI (World ID/Gitcoin/registry) + kredensial
  — sampai itu, operator registry adalah satu-satunya jalur.
- `/v1/wasm` + `/v1/contract` tetap local-only divergen;
  keputusan route-through-replicated vs pensiunkan route v1
  belum diambil (batch ini fail-closed soal fee + label
  `replicated:false`).
- Batch 24 berikutnya (audit): privacy commitment binding /
  kunci experimental-off, klaim KZG/quantum Go, auth sidecar,
  batas kedalaman RLP.
- Belum terbukti: savepoint PG antar-mesin (unit in-memory +
  jalur kode PG sama dengan `with_db_unit` yang sudah ada),
  external audit.
