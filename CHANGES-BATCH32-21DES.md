# Batch 32 — CI pin SHA terverifikasi + status docs (21 Des 2026)

## CI action pinning (sisa batch 26)

Semua action di `ci.yml` + `deploy-wallet.yml` kini di-pin
**full commit SHA** (versi di komentar trailing), bukan tag
mayor yang bisa dipindah. Setiap SHA diverifikasi 21 Des
2026 terhadap repo resmi action-nya via `git ls-remote`
(tag -> SHA), tidak ada SHA karangan:

| Action | Versi | SHA (awal) |
|---|---|---|
| actions/checkout | v4.4.0 | 11d5960a |
| actions/setup-node | v4.4.0 | 49933ea5 |
| actions/setup-go | v5.6.0 | 40f1582b |
| actions/setup-python | v5.6.0 | a26af69b |
| actions/configure-pages | v5.0.0 | 983d7736 |
| actions/upload-pages-artifact | v3.0.1 | 56afc609 |
| actions/deploy-pages | v4.0.5 | d6db9016 |
| Swatinem/rust-cache | v2.9.3 | d1527c8f (peeled commit) |
| dtolnay/rust-toolchain | stable branch | e3de266d + `toolchain: stable` eksplisit |

Catatan dtolnay: nama branch `stable` biasanya memilih
toolchain; pin SHA tanpa input akan mengubah semantik, jadi
`toolchain: stable` ditambahkan eksplisit di ketiga job
(termasuk job lint yang juga membawa `components`).

Verifikasi lokal: tidak ada `uses:` tanpa SHA 40-hex, kedua
workflow parse YAML valid. CI remote pada commit ini adalah
bukti akhir pin bekerja (cek setelah push).

## Docs

README status notice diperbarui jujur: 661 test batch 31,
ringkasan batch 28-32, storage per-record. Klaim lain tidak
diubah; status pre-mainnet/testnet OFF/no external audit
tetap eksplisit.

## Sisa / belum

- Image Docker di CI (`postgres:16-alpine`, base image
  Dockerfile) belum di-pin digest — langkah berikutnya bila
  mau supply-chain penuh.
- Lint/vuln job masih non-blocking (batch 26) sampai cleanup
  fmt/clippy + triase cargo-audit; tidak dipromosikan
  sepihak jadi blocking yang permanen merah.
- Wallet: tidak ada sisa non-keputusan yang ditemukan di
  batch ini (RPC lokal jujur + password min 12 + mnemonic
  flow sudah batch 26).
