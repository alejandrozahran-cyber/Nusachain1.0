# Batch 49 — Safety wallet/L3: dry-run unsigned, quote guard, chain confirm (22 Des 2026)

Tanpa anti-spam fee (dicoret Founder), tanpa QRIS/payment,
VPS/testnet tidak disentuh, zahran-2-chain tidak disentuh,
keputusan Founder tidak diputuskan sepihak.

- **L3 dry-run tidak lagi bisa di-replay/broadcast.**
  `post_signed` dry-run sebelumnya mengembalikan signed headers +
  payload penuh (request siap POST ulang oleh siapa pun yang
  memegang respons dry-run), dan `send_native_tx` dry-run
  mengembalikan `raw_hex` tx bertanda tangan penuh (siap
  `nusa_sendRawTx`). Sekarang dry-run **tidak menandatangani sama
  sekali**: `post_signed` mengembalikan deskripsi unsigned/redacted
  (method/path/signer/chain_id + nama field payload, tanpa nilai,
  nonce, timestamp, signature); `send_native_tx` mengembalikan
  intent unsigned (from/to/amount/fee/sequence/chain_id/memo_len,
  tanpa `raw_hex`/`tx_hash`), dengan validasi non-negatif yang sama.
- **Web wallet `mode` bug:** `finally` di
  `handleWalletModalConfirm` mereferensikan `mode` yang tidak
  terdefinisi (ReferenceError di setiap create/unlock, menutupi
  hasil sebenarnya). Mode kini di-capture sebelum `try`.
- **Swap quote guard + slippage:** execute sebelumnya memakai
  quote cache basi/beda amount dan jatuh ke `min_amount_out=1`
  (tanpa perlindungan slippage) bila quote kosong; slippage tidak
  divalidasi (NaN/negatif/>100% dari DOM yang dimanipulasi).
  Sekarang: slippage divalidasi 0–50% (bps integer), min-out
  BigInt eksak dan tidak pernah diam-diam 1, quote cache
  di-invalidate saat input berubah + race guard sequence, execute
  selalu re-quote segar dan abort untuk konfirmasi ulang bila
  harga bergerak melebihi toleransi sejak quote ditampilkan.
- **Chain-change confirm:** node yang melaporkan chain dikenal
  berbeda dari sebelumnya kini memblokir aksi signing pertama
  sampai user menekan tombol konfirmasi eksplisit di notice
  (sebelumnya hanya notice, klik berikutnya langsung signing di
  chain baru). Re-verify tidak menghapus pending; chain yang
  sudah dikonfirmasi dipersist (chain pending tidak pernah
  dipersist sebagai confirmed), jadi reload di chain sama tidak
  memblokir ulang.
- **CLI wallet chain verify + BigInt token amount:**
  `NUSA_CHAIN_ID` divalidasi u32 (sebelumnya sampah jadi NaN/0
  via `>>> 0`); node diverifikasi via `eth_chainId` sekali per
  proses sebelum signing/broadcast dan sebelum hasil baca
  dipercaya (fail-closed bila beda chain). `token-create` supply
  dan `token-transfer` amount tidak lagi lewat `Number(...)`
  (rounding diam-diam di atas 2^53) melainkan literal integer
  BigInt utuh di JSON; `module --body` diteruskan mentah agar
  amount u128 tidak ter-rounding oleh parse+reserialize.

Tes: L3 `unittest discover` **82 passed**; web-wallet
`node --test` **21 passed**; wallet-app `node test.mjs` pass.
Rust tidak disentuh batch ini (workspace tetap 748/0/13 dari
batch 48).

Sisa jujur: konfirmasi chain-change web wallet belum diuji di
browser nyata (logika murni teruji unit); CLI verify menambah
satu RPC `eth_chainId` per proses — node lama tanpa method itu
akan fail-closed (disengaja).
