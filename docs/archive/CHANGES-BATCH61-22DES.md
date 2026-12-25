# Batch 61 — Websocket sejati /events/ws untuk explorer live updates (22 Des 2026)

Tanpa anti-spam fee dinamis (dicoret Founder), tanpa
QRIS/payment, tanpa menyentuh VPS/testnet/zahran-2-chain,
tanpa keputusan Founder sepihak. Klaim TPS tidak berubah
(~149 finalized terukur).

## Kenapa sekarang bisa

Batch 46 memilih long-poll karena layer hyper auth
meng-collect seluruh body respons sebelum membalas, sehingga
stream WS/SSE tidak pernah flush. Batch ini meng-intercept
`GET /events/ws` di layer hyper **sebelum** body-collect:
handshake divalidasi, socket di-upgrade via
`hyper::upgrade::on`, dan sesi websocket berjalan di task
sendiri. Jalur HTTP biasa (auth POST, signed-request,
admission, persist) tidak berubah sama sekali.
`GET /events/poll` dipertahankan utuh sebagai fallback.

## Implementasi

- `src/rpc/websocket.rs` (baru): server RFC 6455 minimal
  yang ditulis sendiri, bukan tokio-tungstenite. Alasan:
  `sha1` + `base64` sudah ada di Cargo.lock sebagai
  dependensi transitif (lock hanya bertambah 2 edge
  dependensi langsung, tanpa crate/versi baru), jadi tidak
  ada risiko kompatibilitas hyper 1.x/warp 0.4 dan tidak ada
  permukaan supply-chain baru. Permukaan yang dibutuhkan
  kecil (push event tip; frame klien hanya ping/pong/close)
  dan seluruh aturan parser dites, termasuk kasus hostile.
- Event: `{"type":"tip","height":"<string>","hash":...,
  "changed":bool}` — setara long-poll, height string.
  Snapshot awal saat connect (`changed` hanya bila tip
  sudah melewati `?since=`), lalu push setiap tip berubah.
  Satu watcher bersama membaca tip tiap 250 ms (kadens yang
  sama dengan long-poll per-waiter sebelumnya) dan
  mempublikasikan nilai terbaru ke `tokio::sync::watch`:
  N sesi = 1 pembacaan tip, sesi yang lag resync langsung
  ke height terbaru, tidak ada antrean event per-klien.
  Baca tip korup = tidak mempublikasikan apa pun (fail-closed,
  bukan height palsu), log sekali per rentetan error.
- Auth: `/events/poll` adalah GET publik (API key menjaga
  POST + endpoint fail-closed). Websocket adalah koneksi
  long-lived, jadi endpoint ini lebih ketat: bila
  `RPC_API_KEY` terkonfigurasi, upgrade wajib membawa key
  via header `x-api-key` (diutamakan) atau query `?api_key=`
  (browser `WebSocket` tidak bisa set header), dibandingkan
  constant-time; tanpa key terkonfigurasi, terbuka persis
  seperti long-poll. Explorer yang kena 401 jatuh ke
  long-poll. Catatan jujur: token di query bisa tercatat di
  log proxy — header lebih aman untuk klien non-browser.
  Tambahan: bila `RPC_CORS_ORIGINS` terkonfigurasi, `Origin`
  browser di luar allowlist ditolak 403 (browser tidak
  menerapkan CORS ke websocket).
- Batas resource (cap/timeout saja, tanpa fee): maks 64 sesi
  bersamaan (env `RPC_WS_MAX_CONNECTIONS`, clamp [1, 1024],
  pola batch 47; kelebihan = 503), sesi juga memegang permit
  `max_connections` global selama hidupnya, payload frame
  dan pesan hasil reassembly maks 16 KiB, ping server tiap
  30 dtk, idle tanpa frame masuk 75 dtk = putus, write
  timeout 10 dtk sehingga slow consumer diputus alih-alih
  menumpuk buffer. Buffer baca yang tidak mungkin
  menyelesaikan frame legal diputus (anti-flood).
- Parser frame menolak: frame klien tak termask, opcode tak
  dikenal, bit RSV, control frame terfragmentasi / >125
  byte, payload terdeklarasi raksasa (ditolak dari header
  sebelum body tiba, termasuk bentuk 127-bit),
  encoding panjang non-minimal, MSB panjang ter-set, close
  code invalid / payload close 1 byte, teks UTF-8 invalid
  (close 1007), fragmentasi yang melanggar urutan.
  Fragmentasi pesan yang benar di-reassembly dengan cap
  total; pesan data klien divalidasi lalu diabaikan (stream
  read-only). Close handshake di-echo; shutdown server
  (Ctrl-C) mengirim close 1001 ke semua sesi lalu drain
  singkat sebelum proses berakhir — sebelumnya SIGINT
  membunuh proses seketika.
- Explorer frontend: websocket sebagai transport utama
  (`buildEventsWsUrl`: http→ws, https→wss), fallback satu
  siklus long-poll setiap socket gagal/putus, reconnect
  backoff eksponensial terbatas 1–30 dtk
  (`nextReconnectDelayMs`), timeout connect 10 dtk, poll
  6 detik tetap safety net. CSP `connect-src` ditambah
  `ws://127.0.0.1:* ws://localhost:* wss:` sejajar izin
  http yang sudah ada (tanpa ini browser memblokir socket).

## Test

Baru 11 test Rust:
- `batch61_handshake_accept_rfc6455_example` (vektor contoh
  RFC 6455 §1.3), `batch61_handshake_rejections` (405/400),
  `batch61_ws_auth_and_origin` (tanpa key terbuka; key
  header/query; origin allowlist).
- `batch61_frame_parser_hostile_cases`,
  `batch61_assembler_fragmentation_and_utf8`,
  `batch61_connection_limiter_cap`.
- Sesi in-process (duplex): `batch61_session_tip_events_
  ping_pong_close` (snapshot awal, push height baru,
  ping→pong, close bersih),
  `batch61_session_rejects_unmasked_and_idle_and_shutdown`
  (close 1002, idle timeout, shutdown 1001),
  `batch61_session_slow_consumer_disconnected` (write
  timeout memutus pembaca lambat).
- Integrasi hyper/TCP asli: `batch61_ws_upgrade_over_real_
  hyper` (plain GET = 426, upgrade = 101 + accept benar,
  frame tip awal, ping→pong, close echo) dan
  `batch61_ws_upgrade_auth_rejected_when_key_configured`
  (tanpa/salah key = 401, key benar = 101).

JS explorer: +2 test (`buildEventsWsUrl`,
`nextReconnectDelayMs`), suite `node test.mjs` 12/12 lulus,
`node --check app.js` bersih.

Workspace (`cargo test --workspace --locked`):
**765 passed / 0 failed / 15 ignored** (batch 60: 754/0/15; +11 test baru).

## Sisa / belum

- Belum diuji di browser asli (belum ada testnet/VPS yang
  disentuh, sesuai larangan): bukti saat ini tes in-process
  + TCP/hyper asli + suite JS. Perilaku proxy/reverse-proxy
  yang tidak meneruskan upgrade ditangani fallback
  long-poll, belum diverifikasi di deployment nyata.
- Bila `RPC_API_KEY` terkonfigurasi, explorer publik tidak
  bisa memakai websocket (tidak punya key) dan memakai
  long-poll — konsekuensi disengaja dari auth yang lebih
  ketat; mengubahnya butuh keputusan Founder soal model
  auth endpoint publik.
- `docs/DEX_API.md` masih menyatakan websocket DEX belum
  ada — tetap akurat (yang ada sekarang hanya stream tip
  explorer), tidak diubah. README tidak mengklaim
  websocket/long-poll, tidak diubah.
- Gate 1–2 multi-machine tetap in-process saja; CI remote
  belum teramati (gh belum auth).
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal.
