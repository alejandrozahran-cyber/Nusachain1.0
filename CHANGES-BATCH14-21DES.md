# Batch 14 — 21 Desember 2026

Roadmap 2.20 (parsial, scope aman): ERC-20-like approve/allowance/
transferFrom untuk token fungible registry. Arsitektur tidak berubah;
testnet/watchdog/tunnel tetap OFF; cap suplai native 19.000.000 NUSA
tidak tersentuh (token registry terpisah dari suplai native).

## Yang dikerjakan

- `src/rpc/token.rs`:
  - `approve_erc20(token, owner, spender, amount)` — set/replace
    allowance (tidak pernah menambah); approve 0 = revoke; amount
    boleh melebihi saldo (semantik ERC-20 standar, transferFrom tetap
    cek saldo).
  - `get_erc20_allowance(token, owner, spender)` — query read-only.
  - `transfer_from_erc20(token, spender, from, to, amount)` — wajib
    allowance >= amount DAN saldo >= amount; allowance dikurangi
    tepat `amount` (termasuk self-transfer dan spender == from;
    tidak ada exemption infinite-allowance/self). Gagal = tidak ada
    yang berubah (allowance dicek di bawah write lock-nya sehingga
    spend konkuren atas allowance yang sama terserialisasi; shadow
    balance + allowance hanya diupdate setelah transfer core sukses).
    Amount 0 = no-op sukses, allowance utuh.
  - Persistensi mengikuti pola shadow-ledger yang ada: allowance
    disimpan di registry (`erc20_allowances`) dan ikut
    `snapshot()`/`restore()` token (format v1, field `allowances`
    per token: owner -> spender -> decimal string). Snapshot lama
    tanpa field itu tetap bisa di-restore; field tidak di-emit
    selama tidak ada allowance (byte snapshot state tanpa allowance
    identik format lama). Allowance rusak di snapshot menolak
    seluruh restore, sama seperti balance rusak. Allowance nol
    di-prune.
  - Guard jalur allowance (lebih ketat dari transfer biasa, tidak
    pernah lebih lemah): simbol reserved protokol (NUSA/NUSD/WNUSA/
    USDC/USDT/WETH — set yang sama dengan guard `create_token`)
    ditolak untuk approve/transferFrom; akun `system:*` dan zero
    supply-holder tidak bisa mendelegasikan. Transfer biasa
    (`transfer_erc20`/`transfer_asset`) tidak berubah — stablecoin/
    bridge tetap bisa memindahkan NUSD/WNUSA/USDC secara internal.
- `src/rpc/server.rs`: route `POST /token/approve`,
  `POST /token/transfer-from`, `GET /token/allowance/{token}/{owner}/{spender}`.
  Route POST otomatis signed-request protected + tereplikasi module
  log + persist token snapshot lewat prefix `token/` yang sudah ada,
  sama seperti `/token/transfer`.
- `src/core/auth.rs`: actor binding signed request —
  `/token/approve` signer wajib == `owner`;
  `/token/transfer-from` signer wajib == `spender` (registry lalu
  menegakkan allowance-nya). Tidak ada auth baru yang lebih lemah.

## Mint/burn fungible: SENGAJA dilewati

Model token ERC20 saat ini tidak punya otoritas creator/owner yang
persisten: `CreateTokenRequest.creator` hanya penerima suplai awal
dan tidak disimpan di snapshot ERC20 (berbeda dengan ERC721 yang
menyimpan creator). Mengarang kebijakan mint/burn (siapa boleh,
batas suplai) tanpa otoritas yang jelas = invent policy, jadi
dilewati. Butuh keputusan: creator persisten + aturan cap mint,
atau dinyatakan fixed-supply selamanya.

## Tes

6 tes adversarial baru (`batch14_*` di `src/rpc/token.rs`):
approve replace/revoke/query + spender tak dikenal; transferFrom
decrement tepat, allowance kurang, spender tanpa allowance, saldo
kurang (allowance tidak terkonsumsi), tanpa partial; self/zero
semantics; reserved + system/supply-holder blocked (transfer biasa
tetap jalan); snapshot/restore allowance + kompatibilitas snapshot
legacy + allowance rusak ditolak; konkuren double-spend allowance
tepat satu yang sukses. Plus actor/protected-path spot checks di
`src/core/auth.rs`.

Hasil: `rpc::token` 13/13, `core::auth` 15/15, full
`cargo test --workspace` hijau (lihat commit).

## Sisa roadmap 2.20 (jujur)

- NFT approve/allowance (ERC721 per-token/operator approval) belum.
- Mint/burn fungible menunggu keputusan otoritas di atas.
- WASM route host storage belum.
- Stablecoin rebalance masih bookkeeping (belum rebalance nyata).
- Amount di body JSON mengikuti pola existing (`u128` number);
  amount > u64 lewat JSON number mengikuti batasan serde_json yang
  sama seperti `/token/transfer` existing.
