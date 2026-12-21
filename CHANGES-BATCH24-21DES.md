# Batch 24 — Privacy Jujur (21 Des 2026)

Menutup rekomendasi batch 24 dari audit internal batch 21:
commitment shielded/private-contract tidak binding, klaim
KZG/quantum Go palsu, Go sidecar tanpa auth + CORS `*`, dan RLP
rekursif tanpa batas. Tanpa fee dinamis (dicoret Zahran), tanpa
QRIS/payment, testnet/VPS tetap OFF, `zahran-2-chain` tidak
disentuh, arsitektur tidak berubah.

## 1. Shielded pool + private contract: hash commitment binding

Masalahnya struktural: guest zkVM hanya bisa aritmetika field,
jadi leaf/commitment di dalam proof tetap aljabar
`((s0+DC1)^2+s1)^2+DC2` — satu persamaan, dua unknown. Penyerang
pilih `s0`, selesaikan `s1`, proof valid, dana orang bisa
di-withdraw (shielded) / kontrak diambil alih (private contract).

Batch 24 tidak lagi mengandalkan leaf aljabar untuk otorisasi.
Setiap record deposit/deploy/call kini menyimpan, terikat dalam
op tereplikasi yang sama:

- **Hash commitment BLAKE3** (derive-key, domain-separated,
  32 byte): shielded mengikat `secret + denomination +
  auth_pubkey`; private contract mengikat `secret + contract_id +
  sha256(state) + program_hash`.
- **Auth pubkey Ed25519** dari signing key turunan secret
  (BLAKE3 derive-key, domain terpisah). Withdraw/call wajib
  membawa tanda tangan auth key record tersebut atas pesan
  kanonis (shielded: denomination/root/nullifier/recipient/
  leaf_index; private contract: contract_id/commitment lama-baru/
  nullifier/sha256 blob baru/hash commitment baru).
- Guest shielded kini mengikat **`leaf_index`**: public input
  ke-4 bukan lagi 0; guest mengakumulasi `sum(dir_i * 2^i)` dan
  assert sama dengan leaf_index, jadi proof satu leaf tidak bisa
  dipresentasikan sebagai leaf lain (termasuk leaf milik
  penyerang sendiri dengan tanda tangannya sendiri).

Test adversarial membuktikan serangan auditnya gagal:
`forged_algebraic_secret_cannot_withdraw` dan
`forged_algebraic_secret_cannot_call` menyelesaikan `s1` via
Tonelli-Shanks (leaf/commitment cocok, proof aljabar benar-benar
terbukti), lalu registry menolak di cek tanda tangan auth —
nullifier tidak terkonsumsi, state tidak berubah, pemilik asli
tetap bisa withdraw/call sesudahnya.

**Jujur soal batasnya:**

- Tetap **OFF default** di balik `NUSA_ENABLE_EXPERIMENTAL_ZK`;
  produksi harus tetap OFF (fail-closed) sampai external audit +
  konstruksi unlinkable nyata (hash teraudit di sirkuit, mis.
  Poseidon2) ada.
- Withdraw v2 **linkable** ke record deposit-nya (leaf_index +
  auth_pubkey publik). Ini perbaikan binding otorisasi, **bukan**
  privasi unlinkable ala Tornado, dan tidak boleh dipasarkan
  sebagai "private".
- **Migrasi:** snapshot format v2. Snapshot v1 (commitment
  aljabar saja) **ditolak** saat restore — commitment lama tidak
  valid di v2, harus redeposit/redeploy; escrow v1 (kalau ada)
  butuh recovery manual operator. Tidak ada jalur upgrade diam.
- API berubah: deposit wajib `hash_commitment` + `auth_pubkey`;
  withdraw wajib `leaf_index` + `auth_signature`; deploy/call
  private contract wajib field binding yang sama. CLI
  `zkvm_prove shielded-deposit/withdraw` mengeluarkan field baru.

## 2. Klaim KZG/quantum palsu dicabut

- **Go `QuantumVerify` dihapus.** Itu hanya
  `sha3-512(pubkey || message)` — siapa pun bisa memalsukan
  "signature" dari input publik, dan output `QuantumSign` tidak
  pernah bisa lolos verifikasinya sendiri. Pengganti jujur:
  **Ed25519** (`Ed25519Verify/Sign`, stdlib) untuk cek signature
  mempool Go (`sig_alg` kosong/`ed25519`; `quantum` ditolak).
  Kyber512 tetap sebagai **KEM** (bukan signature). Sidecar Go
  tidak punya skema signature post-quantum — dinyatakan di kode
  dan README. Test: forgery hash-of-public-inputs ditolak.
- **KZG WASM dicabut.** Commitment bytecode dulu KZG10 dengan
  universal params dari seed publik `[42; 32]` (opening bisa
  dipalsukan siapa pun) dan tidak pernah diverifikasi openingnya.
  Sekarang hash commitment **BLAKE3**; label `blake3_...`, stats
  `kzg_commitments: false`, crate `ark-*` dihapus dari Cargo.
  Commitment lama yang terpersist tetap disimpan sebagai byte
  opak untuk kompatibilitas snapshot — tidak ada yang
  memverifikasi opening terhadapnya.
- **KZG Go dicabut.** DA layer yang melabeli sha256 sebagai
  "KZG commitment" kini `HashCommitments` domain-separated;
  modular architecture yang commit KZG gnark dengan SRS tau
  dikenal (`-1`) kini hash commitment SHA-256. Dependensi gnark
  dihapus (`go mod tidy`).

## 3. Go sidecar: auth + localhost + CORS allowlist

- Bind default **`127.0.0.1`** (`NUSA_GO_BIND_ADDR` untuk
  override eksplisit; compose mengeset `0.0.0.0` di dalam
  container karena port host sudah localhost-only dan Rust
  container harus bisa menjangkaunya di network compose).
- **Event ingestion auth:** `/v1/events/*` dan
  `/v1/mempool/submit` wajib `Authorization: Bearer <token>`
  atau `X-Nusa-Event-Token` bila token dikonfigurasi
  (`NUSA_GO_EVENT_TOKEN`/`GO_EVENT_TOKEN`, compare constant-time).
  **Fail-closed bila DB:** `DATABASE_URL` terisi tapi token
  kosong → sidecar menolak start, supaya event palsu tidak bisa
  menimpa baris kanonis DB. Rust producer mengirim token dari
  `GO_EVENT_TOKEN`; compose meneruskan env yang sama ke kedua
  service.
- **CORS allowlist:** `NUSA_GO_CORS_ORIGINS` daftar origin
  eksplisit; default tidak ada header CORS sama sekali; `*`
  ditolak saat startup.

## 4. RLP: batas kedalaman + ukuran

- Decoder RLP rekursif (`core/eth_tx.rs`) kini dibatasi
  `MAX_RLP_DEPTH = 16` (tx sah paling dalam ~3) dan
  `MAX_RLP_INPUT_BYTES = 256 KiB`, dicek sebelum/selama decode.
- Test `deeply_nested_rlp_rejected_without_stack_overflow`:
  nesting 100 ribu level dan input oversize ditolak dengan error
  depth/size, bukan abort stack overflow.

## Test

- Rust workspace: **611 passed / 0 failed / 9 ignored**
  (172 lib + 401 bin + 19 zkvm_prove + 10 pq-ffi + 2 pq CLI +
  7 nusa-vm). Termasuk 2 test adversarial forgery baru, test RLP
  nesting, dan test binding hash commitment.
- Go: `l1-core` `go test ./...` hijau semua paket (termasuk
  `pkg/crypto` forgery Ed25519 dan `cmd/nusa` auth/CORS/bind);
  `kms` dan `explorer-backend` juga hijau.
  `scripts/test_compose_sidecar.py` OK (statis).
- Secret scan diff (termasuk file baru): 0 temuan nyata.

## Sisa / belum terbukti

- Unlinkability shielded nyata (hash teraudit di sirkuit),
  anonymity set, rotasi epoch pool: belum ada; gate tetap OFF.
- Private contract: proof kontinuitas, bukan kebenaran eksekusi
  WASM/blob; viewing key simetris tak bisa revoke (tidak berubah).
- BLS aggregation: tidak ada (klaim KZG dicabut, bukan diganti
  BLS). PQ konsensus, external audit, testnet publik: tetap
  pending keputusan/jadwal Zahran.
