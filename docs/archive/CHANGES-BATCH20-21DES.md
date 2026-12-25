# Batch 20 — 21 Desember 2026

Menutup dua batas jujur batch 12: (1) eksekusi gate harness masih
epoch-0 equal-weight, stake-weighted baru terbukti di level tally;
(2) determinisme op governance butuh Postgres. Arsitektur tidak
berubah; parameter governance/kuorum tidak diubah (konstanta yang
ada dipakai apa adanya); cap suplai native 19.000.000 NUSA tidak
tersentuh; testnet/watchdog/tunnel tetap OFF; tidak ada item
keputusan yang dikerjakan.

## Stake-weighted execution end-to-end (in-process)

`gate_weighted_epoch_execution_end_to_end` (gate_tests.rs): 10
replika independen, `epoch_blocks = 3`. h1–h2 epoch 0
(equal-weight) sambil 10 validator stake tidak sama rata
(40/10/10/10/5/5/5/5/5/5, total 100 unit, threshold weighted
`floor(2·total/3)+1`); boundary h2 men-snapshot epoch 1; h3–h5
eksekusi weighted penuh (proposer `proposer_for_weighted`,
proposal terikat `weights_hash`, prevote/precommit tally
certified weighted, finalisasi lewat `apply_block_payload`);
boundary h5 men-snapshot epoch 2; h6 eksekusi epoch 2.

Terbukti lewat jalur nyata, state root identik di 10 replika di
setiap height:

- Snapshot epoch identik di semua replika (urutan set, weights,
  suspended, effective height); proposer weighted diturunkan
  identik di semua replika; proposal dengan weights_hash hasil
  rekayasa (proposer mengklaim distribusi lain) ditolak.
- Mayoritas weight/minoritas count finalisasi: 4–5 validator
  weight 70 (h3), lalu 2–3 validator weight 145/200 (h6).
- Mayoritas count/minoritas weight TIDAK finalisasi: 9 dari 10
  online tapi whale (40) offline = weight 60 < threshold →
  apply menolak, state tidak berubah. Validator berat offline =
  halt aman, bukan fork.
- Equivocation minoritas weight (30 < 1/3 total) tidak bisa
  finalisasi blok konflik (tally 30 vs threshold; split honest
  terburuk 70 vs 60), evidence terdeteksi tracker untuk kelima
  double-precommit, blok jujur finalisasi di semua replika.
- Stake berubah di tengah epoch (v9 +100 di h3) tidak mengubah
  weights/threshold epoch berjalan; baru berlaku epoch 2
  (total 200, v9 memimpin set).

## Bug nyata yang ditemukan & diperbaiki (jalur weighted)

1. **Tally finalisasi tidak state-bound.** `apply_block_payload`
   memakai `vote_tally` biasa: precommit untuk block hash yang
   sama tapi post-state hash berbeda ikut terhitung kuorum.
   Jalur sertifikasi snapshot sudah certified; apply sekarang
   juga `vote_tally_certified` terhadap post-state hash payload.
   Loop konsensus (polka prevote + trigger finalisasi), koleksi
   polka, `verify_polka_votes`, dan `try_unlock` diselaraskan
   state-bound juga — prevote beda state hash tidak bisa
   meng-unlock validator yang terkunci.
2. **`last_commit_signers` tidak diverifikasi.** Proposer bisa
   mengarang signer untuk melindungi sekutu offline dari
   liveness jailing, atau mem-frame signer jujur dengan
   menghilangkannya dari daftar; verifier hanya cek urutan +
   membership. Sekarang proposal/payload membawa precommit
   blok sebelumnya yang bertanda tangan (`last_commit_votes`),
   dan daftar signer wajib persis didukung vote-vote itu —
   state-bound, untuk blok sebelumnya, membentuk kuorum di
   weight height sebelumnya — dicek di `on_proposal` dan
   `apply_block_payload`. Verifikasi terhadap subset precommit
   lokal sengaja TIDAK dipakai: subset itu sah berbeda antar
   node (finalisasi lokal vs sync), jadi exact-match lokal
   akan memutus liveness. Sisa jujur: proposer masih bisa
   menghilangkan signer di atas kuorum (omission framing,
   sama seperti last-commit-info Tendermint); yang tertutup
   adalah signer karangan/shielding dan framing di bawah
   kuorum. Daftar kosong tetap diizinkan (liveness dilewati
   height itu, perilaku lama).
3. **Overflow weights.** `effective_weights` menjumlah dengan
   `sum()` biasa (panic di debug / wrap di release) sementara
   `vote_tally` checked-fallback ke equal-weight — snapshot epoch
   rusak/raksasa bisa membuat proposer/weights_hash beda mode
   dari tally. Sekarang checked, fallback identik. Permille
   proposer `w*1000` juga dibuat overflow-safe untuk semua u128.

## Governance determinism in-process

Backend in-memory sekarang menyimpan proposal/vote governance
(`GovernanceProposalRecord`/`GovernanceVoteRecord` di state.rs)
dengan semantik identik Postgres: logika validasi/escrow/tally
di `rpc::governance` tetap satu, hanya seam persistensi yang
bercabang, string error identik. `module_state_hash` in-memory
mengikat komponen governance dengan struktur JSON yang sama
persis dengan cabang PG (sebelumnya hardcoded kosong).
Export/import snapshot in-memory membawa baris governance
(sebelumnya dibuang → hash mismatch fail-closed). Rollback
spekulatif mencakup store ini lewat clone MemoryDb.

`governance_op_sequence_deterministic_across_replicas`: urutan op
bertanda tangan yang sama (create → vote + vote duplikat →
execute/payout escrow → create → cancel/refund →
execute-setelah-cancel) lewat `execute_module_ops` nyata (nonce
claim, execution clock deterministik, actor binding) dengan
dispatch setara loopback ke `GovernanceRpc` di dua replika
independen → receipt identik byte-per-byte, state hash identik
di tengah dan akhir urutan, saldo identik, eksekusi spekulatif
op governance tidak meninggalkan tulisan.

## Sisa jujur

- Bukti multi-mesin (P2P nyata, partisi, clock skew, crash
  recovery) tetap butuh testnet publik — decision-gated, OFF.
  Gate 1–2 terbukti in-process termasuk weighted; belum
  multi-mesin.
- Perilaku governance khusus Postgres (SQL/savepoint) tetap
  dibuktikan CI lewat tes ignored `pg_governance_*`.
- Omission framing di atas kuorum pada `last_commit_signers`
  masih mungkin (lihat bug 2); menutupnya butuh aturan
  kelengkapan commit yang tidak memutus toleransi subset.
- Fallback derivasi weights dari stake live bila baris epoch
  hilang (EPOCH_BLOCKS berubah) tetap ada sesuai desain lama;
  snapshot boundary adalah jalur normalnya.

## Verifikasi

`cargo test --workspace`: 588 passed, 0 failed (167 lib + 385
bin + 36 lainnya; +2 tes batch 20, tes governance in-memory
menggantikan tes requires-Postgres lama). Secret-scan diff
bersih.
