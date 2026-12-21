# Batch 42 — Height checked (anti-wrap) + fee marketplace integer + clamp peer env (22 Des 2026)

Audit ulang menyeluruh ringkas dari head batch 41
(85060aa): wrapper `Option` lama yang tersisa memang
fail-closed (korup = diam/tidak vote, ter-log oleh
`read_fail_closed`), unwrap produksi yang tersisa
ter-guard/benign, batas body/frame/mempool ada. Gap
non-keputusan yang ditemukan & ditutup batch ini di
bawah. Tanpa anti-spam fee (dicoret Founder), tanpa
QRIS/VPS/testnet, tanpa menyentuh zahran-2-chain,
tanpa keputusan Founder yang diambil sepihak. Skema
hash ter-commit & format persist tidak berubah.

## 1. Height u128→u64 tidak lagi wrap diam-diam

Height internal u128, di wire/snapshot u64. Cast `as u64`
lama me-wrap tip korup/crafted di atas u64::MAX jadi
height kecil yang dipercaya peer/importer, dan
`tip.height + 1` bisa overflow. Helper baru
`height_u64()` (checked) dipakai di:

- Export snapshot (kedua branch mem/PG): tip >u64::MAX
  = error, snapshot ditolak (dulu height wrap lolos
  guard import snapshot-tidak-lebih-baru).
- `supply_summary`: tip >u64::MAX = error, bukan
  reward/halving dari height wrap.
- P2P: status gossip (2 jalur) dilewati + log bila
  overflow; hello saturate u64::MAX (bukan wrap kecil);
  `maybe_request_sync` from_height checked;
  `consensus_tick` fail-closed; `status_json`
  next_height saturating (dulu `as u64 + 1` wrap/panic).
- Producer/miner: `tip.height + 1` checked, block
  >u64::MAX ditolak sebelum eksekusi; epoch snapshot
  & event height saturating, bukan wrap.

## 2. Fee marketplace integer bps untuk semua rate

Fee standar 2,5% sudah integer, tapi fallback f64
untuk fee nonstandar hasil restore snapshot kehilangan
presisi di atas 2^53 base units. Sekarang semua rate
dikonversi ke bps (rounded, sama seperti royalty
batch 31) lalu integer math — hasil standar identik
(250 bps). Rate invalid (non-finite/negatif/≥1, yang
restore sudah tolak) fail-closed: fee = full amount,
guard royalty+fee>price menolak sale-nya.

## 3. Env peer limit di-clamp ke cap MAX

`P2P_MAX_PEERS`/`P2P_MAX_PEERS_PER_IP` dulu tak
terbatas: typo env bisa mematikan bound DoS peer.
Sekarang `resolve_capped_usize` clamp ke
`MAX_P2P_PEERS` (128) / `MAX_P2P_PEERS_PER_IP` (4),
konsisten dengan clamp block limits yang sudah ada.
Absent/invalid/0 tetap default cap seperti sebelumnya.

## Audit yang tidak diubah (jujur)

- Dirty-tracking SQL Postgres penuh: TIDAK dikerjakan
  batch ini — mutasi PG tersebar di banyak jalur SQL,
  churn-nya besar dan risiko root basi bila satu jalur
  terlewat; root PG tetap scan O(state) + tree
  incremental (batch 41). Backend default KV tetap
  incremental penuh. Cache root per-tip ditolak:
  mutasi modul langsung tanpa blok bisa membuat root
  basi diam-diam.
- CI remote: `gh` belum auth di mesin ini, status run
  head batch 41/42 tidak teramati read-only. Bukan
  bukti CI merah/hijau.
- Wrapper `Option` sisa: gossip/proposal/tick p2p
  (fail-closed + log), benchmark-only executor,
  tps_bench, test — dibiarkan, semantiknya benar.

## Test

Baru 1: `batch42_fee_integer_bps_exact_at_any_magnitude`
(2,5% identik & eksak di 2^100, 3,33%→333 bps integer,
rate NaN fail-closed) + assert baru di test resolver
p2p yang ada (`resolve_capped_usize` clamp/default,
`height_u64` batas u64::MAX).

Workspace (`cargo test --workspace --all-targets`):
**743 passed / 0 failed / 13 ignored** (batch 41:
742/0/13; +1 test baru).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI
  remote belum teramati (gh belum auth).
- Postgres: scan entry root tetap O(state);
  dirty-tracking SQL penuh belum (alasan di atas).
- Keputusan Founder terbuka tidak disentuh: block
  time, min stake, vesting/multisig, miner, UBI
  provider, bridge withdraw, GameFi, EVM, testnet
  publik, audit eksternal, Merkle genesis binding.
