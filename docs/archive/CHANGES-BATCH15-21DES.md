# Batch 15 — 21 Desember 2026

Roadmap 2.20 (lanjutan batch 14): ERC-721-like NFT approval —
approve per-token, setApprovalForAll (operator), transferFrom oleh
approved spender/operator. Arsitektur tidak berubah;
testnet/watchdog/tunnel tetap OFF; cap suplai native 19.000.000 NUSA
tidak tersentuh (token registry terpisah dari suplai native).
Guard NFT existing tidak dilemahkan: mint tetap creator-only (bila
creator tercatat), transfer biasa tetap wajib `from == owner`
(core + actor binding signer == `from`).

## Yang dikerjakan

- `src/rpc/token.rs`:
  - `approve_nft(token, caller, token_id, spender: Option)` — set/
    replace approved spender untuk satu token; `spender: None` =
    revoke (ekuivalen approve ke zero address; akun zero sendiri
    ditolak sebagai spender). Hanya owner saat ini atau operator
    approved-for-all dari owner yang boleh; token tidak ada /
    caller bukan owner-operator ditolak tanpa perubahan state.
    Approve ke owner saat ini ditolak.
  - `set_approval_for_all_nft(token, owner, operator, approved)` —
    grant/revoke operator atas semua token owner di koleksi itu.
    Self-approval-for-all ditolak.
  - `transfer_from_nft(token, spender, from, to, token_id)` —
    wajib token ada, `from` == owner saat ini, dan spender adalah
    owner / approved spender / operator dari `from`. Approval
    per-token dibersihkan saat transfer sukses (semua jalur,
    termasuk transfer biasa `transfer_nft` — spender lama tidak
    mempertahankan hak atas token pemilik baru); approval operator
    bersifat per-owner dan tetap berlaku. Gagal = tidak ada yang
    berubah (cek di bawah write lock owners/approvals sehingga
    spend konkuren atas approval yang sama terserialisasi; transfer
    core memverifikasi ulang kepemilikan).
  - Query read-only: `get_nft_approved`, `is_approved_for_all_nft`.
  - Persistensi mengikuti pola shadow-ledger yang ada: approval +
    operator disimpan di registry (`erc721_approvals` /
    `erc721_operators`) dan ikut `snapshot()`/`restore()` token
    (format v1, field `approvals`: token_id -> spender dan
    `operators`: owner -> [operator] per koleksi). Snapshot lama
    tanpa field itu tetap bisa di-restore; field tidak di-emit
    selama tidak ada approval/operator (byte snapshot state tanpa
    approval identik format lama). Data approval rusak di snapshot
    menolak seluruh restore (approval untuk token tidak ada,
    spender kosong/system/zero/== owner, operator == owner/duplikat,
    delegator system/zero, koleksi reserved membawa approval) —
    sama seperti balance rusak.
  - Guard jalur approval (lebih ketat dari transfer biasa, tidak
    pernah lebih lemah, mirroring batch 14): koleksi simbol reserved
    protokol (NUSA/NUSD/WNUSA/USDC/USDT/WETH) ditolak untuk
    approve/setApprovalForAll/transferFrom; owner `system:*`/zero
    tidak bisa mendelegasikan; spender/operator/penerima kosong,
    `system:*`, atau zero ditolak. Transfer biasa (`transfer_nft`)
    tidak berubah selain membersihkan approval per-token —
    perpindahan escrow internal tetap bisa.
- `src/rpc/server.rs`: route `POST /nft/approve`,
  `POST /nft/set-approval-for-all`, `POST /nft/transfer-from`,
  `GET /nft/approved/{token}/{token_id}`,
  `GET /nft/is-approved-for-all/{token}/{owner}/{operator}`.
  Route POST otomatis signed-request protected + tereplikasi module
  log + persist token snapshot lewat prefix `nft/` yang sudah ada,
  sama seperti `/nft/transfer`.
- `src/core/auth.rs`: actor binding signed request —
  `/nft/approve` signer wajib == `caller` (registry lalu mewajibkan
  caller == owner atau operator); `/nft/set-approval-for-all`
  signer wajib == `owner`; `/nft/transfer-from` signer wajib ==
  `spender` (registry lalu menegakkan owner/approved/operator).
  Tidak ada auth baru yang lebih lemah.

## Tes

7 tes adversarial baru (`batch15_*` di `src/rpc/token.rs`):
approved transfer sekali lalu approval bersih (termasuk transfer
biasa membersihkan approval); operator-all transfer banyak token +
operator approve atas nama owner + revoke operator; revoke/replace
approval per-token; unauthorized (approve bukan owner, transferFrom
orang asing, `from` salah, token tidak ada, koleksi tidak dikenal,
approve ke owner, self-operator) ditolak tanpa perubahan state;
reserved + system/zero/kosong diblokir di jalur approval sementara
transfer biasa tetap jalan; snapshot/restore approval+operator +
kompatibilitas snapshot legacy + 8 kasus approval rusak ditolak;
konkuren double-spend approval tepat satu yang sukses. Plus
actor/protected-path spot checks di `src/core/auth.rs`.

Hasil: `batch15_*` 7/7, `batch14_*` + actor/protected-path spot
checks tetap hijau, full `cargo test --workspace` hijau:
561 passed / 0 failed / 9 ignored (554 + 7 tes baru).

## Sisa roadmap 2.20 (jujur)

- Mint/burn fungible menunggu keputusan otoritas (lihat batch 14:
  creator ERC20 tidak persisten di model saat ini).
- WASM route host storage belum.
- Stablecoin rebalance masih bookkeeping (belum rebalance nyata).
- Token_id di body JSON mengikuti pola existing (`u128` number),
  sama seperti `/nft/transfer` existing.
