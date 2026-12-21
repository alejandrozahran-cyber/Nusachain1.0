# Batch 31 — Marketplace: royalty dibayar, currency jujur, anti-wash/shill (21 Des 2026)

Audit batch 21 (sedang): marketplace registry terpisah,
royalty tidak pernah dibayar, currency diabaikan, wash
allowed, bid bisa terkunci. Batch ini menutup tiga yang
pertama yang tidak butuh keputusan Direktur. (Oracle/
stablecoin/GameFi lanjutan dari batch 25 sisanya adalah
keputusan: set oracle independen, cover bad debt, GameFi
rules — tidak diputuskan sepihak.)

## Perubahan

1. **Royalty creator benar-benar dibayar** di `buy_nft` dan
   `end_auction`: `royalty_percentage` desimal sesuai docs
   (0.1 = 10%) dikonversi ke bps sekali lalu integer math
   (deterministik antar validator), dipotong dari proceeds
   seller, dibayar ke creator sebagai leg transfer sendiri
   dengan rollback leg sebelumnya bila gagal. Breakdown
   respons melaporkan `royalty_to_creator` nyata + `creator`
   (sebelumnya selalu `"0"` padahal docs menjanjikan angka).
2. **Validasi royalty**: non-finite/negatif/>50% ditolak di
   mint; snapshot restore yang membawa royalty invalid
   membuat sale fail-closed, bukan membayar royalty ngawur.
3. **Currency jujur**: listing non-NUSA ditolak di list
   (sebelumnya diterima lalu diam-diam settle dalam NUSA —
   mispricing). Buy mengecek ulang currency listing hasil
   restore. Case-insensitive `NUSA`.
4. **Anti-wash/shill**: buyer tidak bisa membeli listing
   sendiri; seller tidak bisa bid di auction sendiri
   (shill bidding dengan escrow sendiri).

## Batas jujur

Wash antar akun alt tetap mungkin (tidak ada identitas
nyata); guard ini menutup wash/shill satu akun yang paling
murah. Registry marketplace tetap terpisah dari token
ERC721 internal — unifikasi registry adalah perubahan
arsitektur, bukan batch ini.

## Test

Baru: royalty invalid ditolak, currency USD ditolak,
wash ditolak, primary sale lalu secondary sale 10 NUSA
dengan royalty 10% = tepat 1 NUSA ke creator, fee 2.5%,
seller terima sisanya; bounds bps. Test marketplace lama
(9) tetap hijau — creator=seller menerima royalty sebagai
bagian proceeds, saldo akhir identik.

Workspace: **661 passed / 0 failed / 9 ignored**.
