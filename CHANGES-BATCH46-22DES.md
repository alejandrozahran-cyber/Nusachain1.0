# Batch 46 — Explorer long-poll /events/poll + CHANGELOG (22 Des 2026)

Tanpa anti-spam fee (dicoret Founder), tanpa QRIS/VPS/
testnet, tanpa menyentuh zahran-2-chain, tanpa keputusan
Founder sepihak.

## Kenapa long-poll, bukan websocket/SSE

Layer hyper auth di depan warp mengumpulkan (collect)
seluruh body respons sebelum membalas. Stream WS/SSE
lewat layer itu tidak akan pernah flush dan akan memaku
satu connection permit selamanya. Mengubah tipe body
respons jadi streaming adalah refactor terpisah yang
berisiko di jalur auth; long-poll memberi perilaku
user-visible yang sama lewat layer yang ada, jujur
dinyatakan sebagai long-poll, bukan diklaim websocket.

## Implementasi

- `GET /events/poll?since=<height>&timeout_ms=<ms>`:
  kembali segera saat tip melewati `since`, atau setelah
  timeout (clamp [0, 25.000] ms, default 20.000) dengan
  `changed:false`. Tanpa `since` = tip saat ini langsung.
- Waiter dibatasi 64 (guard RAII); kelebihan = 503,
  klien jatuh ke refresh periodik yang sudah ada.
  Long-poll tidak bisa menghabiskan connection pool.
- Baca tip korup = 500 fail-closed, bukan height palsu.
- Explorer frontend: loop long-poll ke `rpcBase/events/poll`,
  `changed` memicu `refreshAll()` segera; poll 6 detik
  tetap sebagai safety net; error/503 backoff 6 detik.
- CHANGELOG: entri batch 22–46 (sebelumnya berhenti di 21).

## Test

Baru 1: `batch46_event_poll_helpers` (clamp timeout,
semantik tip_changed, cap waiter + drop membebaskan).
`node --check explorer-frontend/app.js` bersih.
Workspace (`cargo test --workspace --all-targets`):
**746 passed / 0 failed / 13 ignored** (batch 45:
745/0/13; +1 test baru).

## Sisa / belum

- Websocket/SSE sejati menunggu refactor streaming body
  di layer hyper (di luar batch ini, alasan di atas).
- Gate 1–2 multi-machine tetap in-process saja; CI remote
  belum teramati (gh belum auth).
- Postgres: scan entry root tetap O(state); dirty-tracking
  SQL penuh belum (alasan batch 42: mutasi tersebar di
  banyak jalur SQL, risiko root basi bila satu jalur
  terlewat; backend default KV incremental penuh).
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal,
  Merkle genesis binding.
