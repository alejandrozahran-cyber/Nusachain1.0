# Batch 45 — Price impact DEX eksak, quote = swap (22 Des 2026)

Tanpa anti-spam fee (dicoret Founder), tanpa QRIS/VPS/
testnet, tanpa menyentuh zahran-2-chain, tanpa keputusan
Founder sepihak. Matematika swap/reserve tidak berubah;
yang berubah hanya pelaporan price impact.

## Masalah

Dua rumus berbeda untuk angka yang sama:
- Swap: rasio harga sebelum/sesudah dalam f64 (presisi
  hilang di atas 2^53 base units).
- Quote: `amount_in / reserve_in * 100` — angka yang
  berbeda material. Contoh pool 10.000/10.000, in 1.000:
  quote lama bilang 10.00%, impact sebenarnya 17.33%.
  User menyetujui swap berdasarkan quote yang understated.

## Perbaikan

`price_impact_bps` eksak integer 256-bit:
`1 - ((reserve_out-amount_out)/(reserve_in+amount_in)) /
(reserve_out/reserve_in)`, long-division desimal atas
produk 256-bit, eksak di magnitudo reserve berapa pun.
Dipakai jalur quote DAN swap, jadi quote selalu sama
dengan laporan eksekusi. Pool degenerat (reserve 0 /
amount_out >= reserve_out) fail-closed 10.000 bps.
Field `price_impact` tetap string persen 2 desimal
("17.33%"); field aditif baru `price_impact_bps` (string).
`fee_percent_string` juga integer sekarang (fee hasil
restore snapshot raksasa tidak lagi lewat f64).

Sengaja tidak diubah: `prices.token_a_to_b` di get_pool
tetap f64 display-only (reserve eksak tersedia sebagai
string di respons yang sama); mengubah tipenya akan
mematahkan klien tanpa gain keamanan.

## Test

Baru 1: `batch45_price_impact_exact_bps_quote_equals_swap_formula`
(17.33% vs quote lama 10.00%, eksak di reserve 2^100,
degenerat 100%, fee string integer). Workspace
(`cargo test --workspace --all-targets`):
**745 passed / 0 failed / 13 ignored** (batch 44:
744/0/13; +1 test baru).

## Sisa / belum

- Gate 1–2 multi-machine tetap in-process saja; CI remote
  belum teramati (gh belum auth).
- Postgres: scan entry root tetap O(state).
- Keputusan Founder terbuka tidak disentuh: block time,
  min stake, vesting/multisig, miner, UBI provider, bridge
  withdraw, GameFi, EVM, testnet publik, audit eksternal,
  Merkle genesis binding.
