# Batch 10 — 21 Des 2026: Gerbang 3 fraud proof adversarial + explorer indexer + web wallet Add Network

## 1. Gerbang publikasi 3: fraud proof tidak bisa me-revert transaksi valid

Temuan kunci: payload proof tidak dipercaya dan tidak pernah di-parse —
verdict murni re-eksekusi tx batch yang disimpan node dari
`pre_batch_state` vs claimed root. Payload palsu/mutasi/replay karena itu
tidak bisa me-revert batch valid secara konstruksi; challenger tidak
menyuplai pre-state root/tx lewat API.

Lubang nyata ditemukan & diperbaiki (`src/rpc/rollups.rs`):
1. **Penghancuran tx valid (kolusi)** — cascade revert meninggalkan tx
   ter-assign ke batch ter-revert selamanya. Sequencer menaruh tx valid
   di bawah root palsu → challenger/sequencer membuktikan fraud → saldo
   rollback dan tx valid hilang permanen. Fix: tx ter-revert kembali
   pending (`reverted_pending`, urutan terjaga), bisa di-batch ulang di
   bawah root jujur; membebani saldo withdrawable pengirim tapi tidak
   memblokir exit user lain.
2. **Race stale-write deposit** — `bridge_deposit` menulis saldo L2 dari
   snapshot sebelum await transfer L1; revert yang mendarat di tengah
   bisa membangkitkan saldo ter-revert. Fix: kredit tepat jumlah deposit
   ke state L2 terkini.
3. **Ukuran tak terbatas** — `MAX_BATCH_TXS = 1_000`,
   `MAX_FRAUD_PROOF_BYTES = 64 KiB`.

9 tes adversarial baru `gate3_*`: bit-flip tiap byte proof, batch id
salah/ekstrem, replay + cross-batch/cross-rollup replay, 8 duplikat
konkuren tepat 1 menang, kolusi sequencer-challenger 3 ronde, boundary
0/1/MAX, batch finalized tidak bisa di-revert, integritas snapshot,
race deposit-vs-revert, encumbrance exit.

**Verdict gerbang 3: tx valid tidak bisa di-revert/dihancurkan fraud
proof; batch root-palsu tetap tertangkap dan cascade-revert, di ukuran
0/1/MAX, di bawah kolusi dan replay.**
Batas jujur: (a) re-eksekusi penuh oleh node, bukan succinct/interactive
fraud proof trustless L1; (b) setelah challenge period + finalisasi,
batch fraud pun berdiri (finalitas optimistic standar); (c)
snapshot/restore tanpa MAC — penulis persistence node bisa menulis ulang
claimed root (tx tetap selamat via re-pending; perlu integritas/MAC
storage sebelum testnet publik); (d) sequencer tunggal masih bisa
menunda tx valid (liveness), tidak lagi menghancurkannya.

## 2. Explorer indexer nyata

Sebelumnya `explorer-backend` proxy RPC stateless. Sekarang:
- `poller.go`: polling RPC node, cross-validasi header vs detail tx,
  fail-closed (data inkonsisten/node mati = index tidak maju), backoff
  eksponensial + recovery otomatis.
- `store.go`: store persisten append-only JSONL (stdlib saja, fsync per
  record, torn-tail truncation, log korup = startup refusal).
- Reorg rollback: walk ke common ancestor, drop orphan, re-index fork,
  termasuk fork lebih pendek dan reorg di tengah sync.
- API dari index: `/api/status`, `/api/blocks`, `/api/blocks/{h}[/txs]`,
  `/api/tx/{hash}`, `/api/address/{addr}/history|txs`, `/api/stats`;
  belum sync = 503 jujur, node mati = data index berlabel stale, saldo
  tidak pernah dikarang. `EXPLORER_INDEX_ENABLED=false` = mode proxy lama.
- Volume persisten di docker/compose. README jujur: **belum ter-deploy
  publik**, terverifikasi vs mock node, belum vs node live.

Tes Go explorer: 13/13 (6 baru mock-node: sync+serve saat node mati,
reorg panjang/pendek persisten lintas restart, restart/torn-tail/korup,
fail-closed + backoff, recovery loop, start-height + duplikat tx),
`-race` hijau, `go vet` bersih.

## 3. Web wallet eth_*/Add Network

- EIP-3085 `wallet_addEthereumChain`: mainnet `0x4e488a84`, testnet
  `0x4e488a85`, NUSA 18 desimal, RPC URL dari input user (tidak ada RPC
  publik bawaan yang diklaim live; URL kosong/relatif/tidak aman ditolak).
- Saldo eth via `eth_getBalance`; fetch gagal tampil tidak diketahui,
  bukan 0.
- Kirim eth via injected wallet (`eth_sendTransaction`, node mengakuinya
  sebagai tx v3), jumlah diskala presisi native 12 desimal ke wei.
  Verifikasi chain-id dipertahankan + chain injected wallet harus sama
  persis, mismatch = penolakan keras sebelum tanda tangan.
- Honest-disabled: signing gaya-Ethereum dari keystore lokal tidak ada
  (crypto.js Ed25519, bukan secp256k1) — dinyatakan eksplisit di UI.
- Tes web-wallet 16/16 (7 baru). Belum teruji MetaMask/node live.

## Tes keseluruhan

Rust workspace, Go explorer, JS web-wallet: lihat laporan batch.
Scan rahasia diff bersih.
