# Batch 47 — Cap env resource RPC (22 Des 2026)

Pola yang sama dengan batch 42–43, diterapkan ke bound
resource RPC yang masih tak terbatas. Tanpa anti-spam fee
(dicoret Founder), tanpa QRIS/VPS/testnet, tanpa menyentuh
zahran-2-chain, tanpa keputusan Founder sepihak. Default
dan nilai in-range tidak berubah.

- `RPC_MAX_BODY_BYTES`: cap 16 MiB (default 2 MiB) — typo
  env tidak lagi membuka body raksasa ke memori.
- `RPC_MAX_CONNECTIONS`: cap 4.096 (default 256).
- `RPC_MAX_CONCURRENT_COMPUTE`: cap 64 (default 4;
  proofs sudah cap 8 sebelumnya).
- `RPC_HEADER_READ_TIMEOUT_SECS` cap 120 (default 10),
  `RPC_BODY_READ_TIMEOUT_SECS` cap 300 (default 15) —
  slow-loris window terbatas.
- `MODULE_OP_WAIT_SECS`: clamp [1, 120] (default 20).
- `FAUCET_MAX_AMOUNT`: cap 1.000 NUSA per claim bahkan di
  dev (faucet sudah dipaksa OFF di mainnet/multi-validator;
  supply invariant tetap bound total mint).

Resolver generik `resolve_capped_u64/usize_env` di
rpc::server; assert baru di test batch 46 yang ada.
Workspace (`cargo test --workspace --all-targets`):
**746 passed / 0 failed / 13 ignored** (sama batch 46).

## Sisa / belum (titik evaluasi)

- Websocket/SSE sejati: refactor streaming body layer hyper.
- Postgres root scan O(state); dirty-tracking SQL penuh
  berisiko root basi (batch 42), KV default incremental.
- Gate 1–2 multi-machine in-process saja; CI remote belum
  teramati (gh belum auth).
- Keputusan Founder terbuka: block time, min stake,
  vesting/multisig, miner, UBI provider, bridge withdraw,
  GameFi, EVM, testnet publik, audit eksternal, Merkle
  genesis binding.
