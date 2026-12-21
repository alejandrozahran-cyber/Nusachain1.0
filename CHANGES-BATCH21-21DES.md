# Batch 21 — 21 Desember 2026

Sapuan klaim jujur + dead-code. Arsitektur tidak berubah; cap
suplai native 19.000.000 NUSA tidak tersentuh; testnet/watchdog/
tunnel tetap OFF; tidak ada item keputusan yang dikerjakan; tidak
ada kode fitur decision-gated yang dihapus.

## Klaim basi yang ditemukan & diperbaiki

Dokumen yang sudah ber-banner SUPERSEDED (API.md, INTEGRATION_STATUS,
PROJECT_COMPLETE, MINING*, PARALLEL*, TPS_OPTIMIZATION, AUDIT_REPORT,
ARCHITECTURE, DOCKER_QUICKSTART, GOVERNANCE_IMPLEMENTATION,
UBI_SUSTAINABLE, ULTIMATE_OPTIMIZATION, README_PARALLEL) tidak diubah
isinya — banner-nya sudah menyatakan klaim di bawahnya (termasuk
50K TPS) bukan state saat ini. Yang diperbaiki adalah dokumen hidup:

- `README.md`: `351+` tes → 588 tes workspace Rust (batch 20);
  status notice diperbarui 21 Des: testnet publik OFF eksplisit,
  gate 1–2 terbukti in-process termasuk stake-weighted (batch 20),
  multi-mesin belum. Explorer tidak lagi "stateless RPC proxy / not
  an indexer" → indexer nyata batch 10 (poller fail-closed, store
  JSONL, reorg rollback, belum ter-deploy publik). Trading bot tidak
  lagi "code only, no autonomous loop" → loop polling profile-gated
  dry-run-default, live trading tidak aktif. Ditambah state batch
  14–19 yang belum tercatat: ERC-20 approve/allowance/transferFrom,
  NFT approve/setApprovalForAll/transferFrom, mint/burn fungible
  belum ada (keputusan), rebalance stablecoin ber-backing collateral,
  WASM host storage, `/wasm/deploy`+`/wasm/execute` tereplikasi
  (content-addressed, registry terikat state hash, WASM-only tanpa
  EVM), auditor kontrak WAT NUSA101-113. Path diagram L3 dikoreksi
  (`l3-ai/src/…`). Daftar dokumentasi kini menunjuk roadmap/
  tokenomics dan menandai whitepaper superseded. Angka TPS sudah
  benar sebelumnya (finalized ~149 conc200; 50K = micro-benchmark
  in-memory, bukan TPS chain) — tidak diubah.
- `docs/TOKEN_NFT_API.md`: endpoint approve batch 14–15 belum ada →
  didokumentasikan (`/token/approve`, `/token/allowance/…`,
  `/token/transfer-from`, `/nft/approve`, `/nft/approved/…`,
  `/nft/set-approval-for-all`, `/nft/is-approved-for-all/…`,
  `/nft/transfer-from`) beserta actor binding + guard reserved/
  system; catatan signed-request (contoh unsigned hanya ilustrasi
  payload); contoh `0xTOKEN_NUSA` total_supply 1.000.000.000 yang
  menyesatkan dihapus; "Coming Next: marketplace/DEX/lending/GameFi"
  (sudah ada) → implemented + sisa keputusan; arsitektur registry
  "(In-Memory)" → module state tereplikasi + snapshot.
- `docs/token-standards.md` + `docs/governance.md`: status
  "OPERATIONAL" dan klaim "Vote weighting" dicabut — governance
  1 akun 1 suara, quorum default 1, bobot stake belum ada
  (keputusan, roadmap 2.19); determinisme in-process batch 20
  dicatat; approve ERC-20/721 dicatat; mint/burn fungible belum ada.
- `TOKENOMICS.md`: tabel penghasilan mining per harga ditandai
  hipotetis murni (tidak ada pasar/harga/listing); likuiditas
  Uniswap/PancakeSwap + market making ditandai planned-only, belum
  ada; "sustainable with high TPS" → angka finalized ~149 TPS, 50K
  micro-benchmark; fair-launch ditandai design intent belum live;
  roadmap kuartal 2026 (tidak terjadi) dihapus → tanpa tanggal,
  ter-gate testnet/audit/keputusan; kontak Discord/Telegram/email/
  governance/transparency placeholder dihapus (belum ada kanal
  resmi). Cap 19M + status note sudah benar, tidak diubah.
- `docs/WHITEPAPER.md`: banner superseded diperkuat dengan ringkasan
  state saat ini (cap 19M ditegakkan, TPS finalized ~149, PQ off
  default tx-v2 saja, bridge committee-attested satu arah, gate 1–2
  in-process, testnet OFF, tanpa audit eksternal) dan menyebut
  klaim spesifik yang bukan sistem saat ini (PoVC, anti-whale,
  L1 Go, 1 NUSA = 1 vote, tanggal 2025).
- `CHANGELOG.md`: entri batch 10–21 ditambahkan; "bridge light
  client" fase 6 dikoreksi jadi committee-attested, bukan trustless.
- `SECURITY.md`: pre-mainnet/testnet OFF/tanpa audit eksternal
  dinyatakan; versi didukung 0.1.x → hanya `main` pre-release;
  email placeholder dihapus (laporan via GitHub private reporting);
  timeline jadi target bukan garansi; bug bounty dinyatakan belum
  ada, tanpa janji reward.
- `docs/DEX_API.md`: roadmap Q2–Q4 2025 + kontak Discord/email
  placeholder + "Last Updated: January 2025" → roadmap tanpa
  tanggal, kontak GitHub issues, 21 Des 2026, status pre-mainnet;
  WebSocket "coming soon" → belum diimplementasikan.
- `ROADMAP-IMPLEMENTASI-20DES.md`: 2.1 miner (cap ditegakkan di
  jalur miner, pajak UBI ke `system:ubi-pool` batch 12 — bukan lagi
  "bypass hard cap / alamat hardcoded"); sisa 2.18 (registry kontrak
  persisten batch 11, registry WASM tereplikasi batch 19, host
  storage batch 16); 2.19 determinisme governance batch 20; catatan
  archive remote basi dihapus; kms tidak lagi "dikarantina di
  archive/" (penulisan ulang aman de-karantina 3); gate 3 "snapshot
  tanpa MAC" → MAC batch 11; entri batch 21 ditambahkan.

## Dead-code / warning (aman, tanpa perubahan perilaku)

`cargo check --workspace --all-targets` sebelum: 187 baris warning
(124 di bin `nusa-node`, termasuk duplikat antar target lib/bin/test).
Diperbaiki:

- Import tak terpakai: `AccountWrite` + `HashMap`
  (block_stm_optimized), `super::*` (parallel_tests), `Trace`
  (zkvm_real), `NUSA_CHAIN_ID`/`TESTNET_CHAIN_ID` (server;
  `MAINNET_CHAIN_ID` hanya dipakai tes → `#[cfg(test)]`),
  `has_weighted_quorum` + `speculative_execute` (p2p;
  `sign_proposal_v3`/`sign_vote` hanya tes → `#[cfg(test)]`).
- `let mut addrs` → `let addrs` (block_stm_optimized).
- Pola `if let Ok(...)` irrefutable di server (CORS attach) →
  `match` eksplisit, perilaku sama.
- Helper mati tanpa pemanggil di seluruh repo dihapus:
  `base_units_per_whole`/`usd_value`/`base_amount_for_usd`
  (rpc/token.rs).
- Dependensi tak terpakai dihapus dari `Cargo.toml`: `dashmap`,
  `crossbeam` (tidak ada referensi di src/l2-vm/examples;
  `Cargo.lock` diperbarui cargo).
- `src/` bersih dari `TODO`/`FIXME`/`unimplemented!`/`todo!`
  (grep, 0 hasil).

Sengaja TIDAK dihapus (kode fitur/API, bukan dead code aman):
modul AES-256, zkVM v2, privacy/private-contract proof structs,
executor variants, cache, dan re-export publik `core/mod.rs`
(warning hanya di target bin; itu permukaan API lib yang dipakai
bin lain/examples). Menghapusnya = menghapus fitur yang sudah
diimplementasikan+teruji atau API publik, di luar scope sapuan aman
ini; warning dead-code sisanya tercatat jujur di bawah.

## Verifikasi

- Grep klaim basi di dokumen hidup: bersih (satu-satunya hit
  "Operational" adalah header tabel README).
- `cargo check --workspace --all-targets`: 187 → 168 baris warning
  (bin `nusa-node` 124 → 118); sisa unused-import hanya re-export
  publik `core/mod.rs` di target bin, sisanya dead-code fitur/API
  di atas.
- `cargo test --workspace`: 588 passed, 0 failed, 9 ignored
  (167 lib + 385 bin + 36 lainnya; sama dengan batch 20 — tidak ada
  tes yang dihapus/ditambah). Secret-scan diff bersih.

## Sisa jujur

- Warning dead-code fitur/API di atas masih ada; menutupnya butuh
  keputusan per modul (wire ke jalur produksi, jadikan API resmi,
  atau hapus fitur) — bukan sapuan mekanis.
- Semua sisa decision-gated tidak berubah: miner PoW, dev fund/
  vesting/multisig, verifikasi UBI, bridge withdraw/vault, GameFi
  achievement, EVM vs WASM-only, mint/burn fungible, parameter
  governance, testnet publik + validator independen, audit
  eksternal. Gate 1–2 multi-mesin belum terbukti.
