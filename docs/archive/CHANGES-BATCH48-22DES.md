# Batch 48 — Bind replicated env params + cap sisa (22 Des 2026)

Audit L1 menemukan parameter eksekusi tereplikasi yang masih
env-only: divergensi antar validator lolos handshake dan baru
ketahuan sebagai state-hash halt. Batch ini mengikatnya ke
`config_hash` lewat resolver murni yang sama dengan konsumennya,
sekali perubahan hash (upgrade terkoordinasi; aman selagi
testnet publik OFF). Tanpa anti-spam fee (dicoret Founder),
tanpa QRIS/VPS/testnet, zahran-2-chain tidak disentuh.
Default dan nilai in-range tidak berubah.

Terikat ke config-hash: operator addresses (sorted),
`NUSA_REQUIRE_PQ`, flag ZK eksperimental, denominasi shielded
(cap MAX_SUPPLY), unjail/unbonding/slash/unsuspend cooldown,
liveness window/pct, bridge threshold + daily outflow,
governance min proposer balance, oracle deviation-min-observations
+ crash band.

Cap/floor baru:
- Unjail/unsuspend: cap 1.000.000 blok, production floor =
  default (50/1000) — `0` instan hanya di dev.
- Unbonding: clamp `[2*epoch, max(2*epoch, 1.000.000)]`;
  release height checked-add (overflow = error, bukan wrap).
- Liveness window cap 1.000.000.
- Bridge threshold: cap 128, production floor 2.
- Daily outflow: `>0`, cap wrapped supply cap whole.
- External checkpoint threshold cap 128, max-age cap 1024
  (konstanta MAX-nya sendiri).
- Oracle min-submitters cap 32.
- Governance quorum cap 1.000.000, min voter/proposer cap
  MAX_SUPPLY, proposer production floor = default; parse
  invalid kini resolusi deterministik, bukan error per proposal.
- Producer `BLOCK_MAX_TXS/OPS` cap 2.500 = limit blok peer.
- Account cache capacity cap 1.000.000; receipt retention
  clamp `[0, 1.000.000]` + cutoff saturating; faucet cooldown
  clamp `[0, 86.400]`.

Sisa jujur: floor `SLASH_PERCENT` production adalah keputusan
Founder (0 kini terlihat & disepakati via hash, tidak
ditetapkan sepihak); `ORACLE_STALE_SECS_<ASSET>` per-asset
tidak bisa dienumerasi ke hash; gate 1–2 multi-machine belum
terbukti; CI remote belum teramati; TPS finalized ~149 tetap.

Workspace (`cargo test --workspace --all-targets --locked`):
**748 passed / 0 failed / 13 ignored**.
