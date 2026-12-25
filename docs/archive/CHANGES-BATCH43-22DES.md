# Batch 43 — Clamp env replay/oracle/consensus (22 Des 2026)

Audit dari head batch 42 (b504b36): beberapa env keamanan
masih tak terbatas, pola yang sama dengan peer-limit yang
di-clamp batch 42. Typo env tidak boleh diam-diam mematikan
bound keamanan. Tanpa anti-spam fee (dicoret Founder), tanpa
QRIS/VPS/testnet, tanpa menyentuh zahran-2-chain, tanpa
keputusan Founder sepihak (cap di bawah adalah batas
keamanan, bukan penetapan nilai parameter). Skema hash
ter-commit & format persist tidak berubah; nilai default dan
in-range tidak berubah.

## 1. AUTH_WINDOW_SECS di-clamp [30, 3600]

Sebelumnya tak terbatas di dua tempat (RPC server + p2p):
nilai raksasa membuat signed request hasil capture bisa
di-replay selama window itu; nilai negatif bisa overflow
cek `window + 900` di p2p. Sekarang satu resolver
`auth::resolve_auth_window_secs` (default 300, invalid/
non-positif → 300) dipakai server, p2p, dan otomatis
config hash (hash memakai field yang sudah ter-resolve).

## 2. Oracle: stale/deviation/min-observations/crash-band capped

- `ORACLE_STALE_SECS` (+ per-asset): clamp [30, 86400],
  default 300 — harga kuno tidak bisa lagi menilai likuidasi.
- `ORACLE_MAX_DEVIATION_PCT`: cap 100% — nilai seperti
  `1e308` sebelumnya mematikan deviation guard diam-diam.
- `ORACLE_DEVIATION_MIN_OBSERVATIONS`: cap 32 — nilai raksasa
  membuat feed selamanya di bootstrap tak terjudge.
- `ORACLE_CRASH_BAND_PCT`: cap 100%.
- Resolver murni baru di `rpc::oracle`; mirror di
  `core::module_log` diberi cap yang sama; config hash
  memakai resolver yang sama persis dengan handler.

## 3. Consensus env capped + satu resolver epoch

- `MAX_ACTIVE_VALIDATORS`: cap 128 (traffic vote BFT O(n²)),
  resolver bersama p2p + producer.
- `CONSENSUS_ROUND_TIMEOUT_MS`: clamp [250, 60000], default
  3000 — 0 sebelumnya view-change storm, raksasa stall liveness.
- `EPOCH_BLOCKS`: satu resolver `resolve_epoch_blocks`
  (default 100, cap 1.000.000) untuk module execution,
  producer, dan p2p — tiga salinan parse lama bisa divergen.
- `NUSA_MIN_BLOCK_TIME_SECS`: batas atas keamanan 3600s
  (nilai block time tetap keputusan Founder yang terbuka).

## Test

Baru 1: `batch43_oracle_env_resolvers_capped` + assert clamp
baru di test resolver p2p yang ada (auth window, epoch,
max-active, round timeout, min block time).

Workspace (`cargo test --workspace --all-targets`):
**744 passed / 0 failed / 13 ignored** (batch 42:
743/0/13; +1 test baru).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  belum teramati (gh belum auth).
- Postgres: scan entry root tetap O(state); dirty-tracking
  SQL penuh belum (alasan batch 42).
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal,
  Merkle genesis binding.
