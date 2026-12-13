# Phase 5 — verified state commitments, roles/oracle/bridge threshold, real zkVM

12 Desember 2026. Di atas fase 4 `8f77ff2f`. Scope: tutup celah jujur
fase 4 — post-state hash divote sebelum final, apply atomik/rollback,
pending ops + receipts persisten, role operator/oracle, oracle harga
median, bridge threshold, leg token non-native, staking/rotasi/slashing
minimal, wallet terenkripsi, explorer histori, lootbox tidak bisa
diprediksi saat beli, privacy stub dimatikan, dan **zkVM
diimplementasikan beneran** (permintaan Zahran: "implementasi aja
zkvmnya"). Lokal saja, tidak ada deploy publik.

## 1. Post-execution state commitment divote (proposal v3)

Proposal BFT v3 mengikat `module_state_hash_prev` **dan**
`module_state_hash_post` ke tanda tangan proposer. Proposer menjalankan
eksekusi spekulatif tx+op untuk menghitung post hash; validator
menjalankan spekulasi yang sama dan **hanya prevote/precommit bila
hash hasil hitungannya sama persis**. Mismatch → proposal dibuang,
tidak ada vote, round timeout → view change, chain lanjut dengan
proposer jujur berikutnya. Apply memeriksa ulang post hash terkomit
dan rollback bila tidak cocok.

Rollback spekulasi/apply: snapshot/restore semua tabel tersentuh
(accounts, module_state, governance + sequence, auth_nonces, blocks,
transactions, block_data, module_ops_pending, module_receipts,
validator stakes/unbonding/epochs, slashed_evidence) dalam satu
transaksi restore + reload state modul in-memory dari snapshot DB.
Jujur: ini bukan satu transaksi DB melintasi dispatch loopback, dan
crash proses di tengah apply tidak tercakup snapshot rollback (efek
per-request bisa persisten tanpa baris blok; dedupe klaim nonce
mencegah double-execute saat resync). Mutasi lokal-saja konkuren
(faucet, wasm/privacy/zkvm) selama spekulasi/apply tidak terkunci dan
bisa ikut ter-rollback — kelas race yang sama seperti fase 4.
Snapshot O(semua tabel) per proposal/apply: cukup untuk skala
acceptance, bukan desain scaling; spekulasi membuat eksekusi ~3×.

Hook tes (default mati): `NUSA_TAMPER_POST_STATE_HASH=1` proposer
mengusulkan post hash `0x…dead`; `NUSA_FAIL_APPLY_AT=after_ops|
after_block_insert` injeksi kegagalan tengah apply (unit test membuktikan
tidak ada state parsial dan re-apply sukses). Perubahan semantik
disengaja: kegagalan transport dispatch sekarang membatalkan apply
dengan rollback/retry, bukan memfinalkan receipt gagal (transien
lokal node akan mendivergensikan state).

## 2. Pending ops + receipts persisten

Tabel `module_ops_pending(op_id, payload, status, received_at)` dan
`module_receipts(op_id, height, idx, success, http_status, response,
signer, path)`. Admission mempersist sebelum ack/gossip; finalisasi
mempersist receipt + menghapus pending dalam satu transaksi sebelum
membangunkan waiter; `GET /module/op/<id>` fallback ke DB. Restart:
pending dipulihkan (dedupe id+(signer,nonce), yang sudah final/nonce
terklaim dibuang) dan di-re-gossip tiap 2 detik. Receipt disimpan
selamanya kecuali `MODULE_RECEIPT_RETENTION_BLOCKS>0`.

## 3. Role operator/oracle

Env `OPERATOR_ADDRESSES` (kosong = tidak ada operator, fail closed),
`ORACLE_ADDRESSES` (fallback operator). Dua lapis: admission menolak
403 sebelum op masuk log; handler memeriksa ulang saat eksekusi
(proposer tidak bisa menyelundupkan op non-operator). Operator-only:
`bridge/mint|burn`, `gamefi/player/reward`, `gamefi/rewards/fund`
(operator == funder), `gamefi/tournament/complete`,
`stablecoin/pause|unpause|rebalance`. Oracle-only: `oracle/price`.
Actor binding signer == field `operator`/`oracle`/`validator`/
`reporter` di body. Rollup deploy/batch/finalize tidak digerbang
(deploy sudah actor-bound; fraud proof harus permissionless).

## 4. Oracle harga median

`POST /oracle/price` bertanda tangan + tereplikasi:
`{"oracle":"nusa1…","asset":"NUSA","price_usd":1.25,"timestamp":…}`.
Harga = median submission segar (`|jam blok deterministik − timestamp|
≤ ORACLE_STALE_SECS`, default 300). `GET /oracle/price` menampilkan
median, kesegaran, dan observasi. Lending + stablecoin hanya memakai
median oracle; field harga dari pemanggil diabaikan. Tidak ada harga
segar → operasi yang butuh harga gagal dengan error oracle yang jelas
(tidak ada fallback diam-diam; seed dev `ORACLE_ALLOW_ENV_PRICE=1` +
`NUSA_PRICE_USD` default mati). Oracle hanya NUSA; kejujuran bergantung
set oracle (belum ada slashing submission buruk).

## 5. Bridge threshold

Mint/unlock butuh operator pengirim ∈ `OPERATOR_ADDRESSES` **dan**
≥ `BRIDGE_THRESHOLD` (default 2) co-signature berbeda dari
operator ∪ validator atas klaim kanonik
`nusa-bridge-claim:v1:{claim_id}:{recipient}:{amount}:{source_chain}`
(Ed25519, `{signer,pubkey,signature}`). `claim_id` terproses persisten
di snapshot bridge — replay ditolak. Mint satu tanda tangan ditolak.
Jujur: threshold membuktikan otorisasi operator/validator, **bukan**
lock/burn di chain sumber (tidak ada light client); wrapped token
adalah pembukuan.

## 6. Leg token non-native (DEX + lending)

DEX dan lending berbagi TokenRegistry node. Aset non-native disebut
simbol (`DEMO`) atau alamat (`0xTOKEN_DEMO`); escrow
`system:dex:{pool_id}` / `system:lending:{asset}`; saldo terlihat via
`GET /token/balance/{token}/{holder}`. Add/remove/swap DEX dan
supply/collateral/borrow/repay/flash-loan/liquidation lending
mendebit/mengkredit token beneran dengan cek saldo dan rollback
multi-leg best-effort. Valuasi lending USD: NUSA dari oracle;
token non-native placeholder terdokumentasi $1 per raw unit (belum
ada feed harga token). Bentuk request lama tetap kompatibel.

## 7. Staking / rotasi / slashing validator (minimal jujur)

Tabel `validator_stakes`, `validator_unbonding`, `slashed_evidence`,
`validator_epochs`; stake masuk module state hash. Op tereplikasi
dieksekusi core: `POST /validator/stake {"validator","amount"}`
(debit akun → stake terkunci), `validator/unstake` (unbonding
`UNBONDING_BLOCKS` default 10, dikredit deterministik), dan
`validator/slash {"validator","reporter","evidence":{"a","b"}}` —
dua pesan vote/proposal bertanda tangan untuk height+round sama
dengan block hash berbeda; kedua tanda tangan diverifikasi milik
tertuduh, slash `SLASH_PERCENT` (default 50) ke `system:treasury`,
validator disuspend, bukti tidak bisa dipakai dua kali, bukti invalid
= receipt gagal tanpa slash.

Set aktif = `VALIDATORS` statis (urutan env) + staker non-suspended
≥ `MIN_VALIDATOR_STAKE` (default 1 NUSA dalam base unit, urutan
alamat), berlaku hanya di batas epoch `EPOCH_BLOCKS` (default 100),
dicatat deterministik di `validator_epochs` saat blok terakhir epoch
sebelumnya apply — identik di semua node termasuk sync. Proposer/
quorum/verifikasi memakai set aktif per height; `/p2p/status`
mengeksposnya. Batasan jujur: bobot vote sama rata (bukan
stake-weighted), validator statis tersuspend baru keluar epoch
berikutnya, belum ada jalur unsuspend, env staking/epoch harus sama
di semua validator. Mode mining: op `validator/*` tidak dieksekusi
(tidak ada route lokal; terdokumentasi), release unbonding jalan.

## 8. zkVM nyata (winterfell STARK, custom minimal VM)

Rute: **winterfell 0.13 STARK + custom minimal VM** (spike membuktikan
crate ter-fetch/ter-build di VM ini; RISC Zero/SP1 tidak diperlukan).
Tidak ada mock/dev mode di mana pun.

- Field Goldilocks `p = 2^64 − 2^32 + 1`. Program straight-line saja
  (tanpa jump/branch/memory): satu accumulator + 4 register input
  read-only; accumulator awal privat (witness) atau publik; input dan
  accumulator akhir (output) publik. Maks 512 instruksi; trace
  dipadding ≥64 baris pangkat dua, lebar 11. Boundary assertions
  mengunci opcode+operand tiap baris, input, output, dan acc awal bila
  publik; public inputs (hash program-ID, input, output, flag+value
  publik/privat) terikat Fiat–Shamir. Epilog tetap 18 instruksi +
  term stabilizer derajat membuat syarat exact-degree winterfell
  berlaku untuk semua program.
- ISA: `NOP, LOADI imm, MOVR i, ADDR i, SUBR i, MULR i, ADDI imm,
  MULI imm, SQUARE, MIXR i (acc=acc²+in[i]), ASSERT_EQR i, INV`.
  Program JSON `[{"op":"SQUARE","operand":0},…]`; program ID =
  sha256 `"nusa-zkvm-program:v1" || (opcode:u8 || operand:u64le)*`.
  **Bukan RISC-V/EVM compatible**, bukan VM smart-contract umum.
  `MIXR` adalah mixing aljabar, bukan hash kriptografis — resistansi
  preimage bergantung polinomial yang dipilih.
- Proof options: 32 queries, blowup 16, grinding 16, quadratic
  extension, FRI folding 8; verifier mensyaratkan
  `MinConjecturedSecurity(95)`.
- Endpoint: `POST /zkvm/execute` (tanpa proof), `POST /zkvm/prove`
  (bertanda tangan; kenyamanan dev — witness yang benar-benar privat
  harus prove lokal), `POST /zkvm/verify` (publik; menolak proof
  palsu/pendek/nol, byte tampered, program salah, public
  input/output tidak cocok), `POST /zkvm/compress` 501,
  `GET /zkvm/stats`.
- Host prover: `cargo run --release --example zkvm_prove -- 42 11 13
  17 19 > verify.json` lalu POST ke `/zkvm/verify`. Guest
  `SQUARE; ADDR 0; SQUARE; ADDR 1; MULI 3; ADDI 7; MIXR 2; INV;
  MULR 3`, x privat=42, input 11/13/17/19. Terukur di VM ini:
  program_id `a0f2ac37…def0d8`, output `13089829146556243666`,
  **proof 22.946 byte, prove 28 ms release (~250–490 ms debug),
  verify <1 ms release (4–5 ms di node debug acceptance)**.
  Tamper 1 byte → ditolak (`QuerySeedProofOfWorkVerificationFailed`);
  public input salah → ditolak (`InconsistentOodConstraintEvaluations`).
- Asumsi keamanan: soundness STARK winterfell pada parameter di atas;
  witness privat hanya aman bila proving lokal (proving di node
  mengekspos witness ke node); program model terbatas seperti di atas.

## 9. Privacy dimatikan, lootbox commit + future-block-hash

Privacy **tidak diimplementasikan**: tidak ada sistem proof ZK, tidak
ada enkripsi nyata. Semua `/privacy/` membalas **501** secara default
(sebelum auth, tidak membakar nonce); flag eksperimen lokal
`ENABLE_EXPERIMENTAL_PRIVACY_ZKVM=1` menjalankan stub lama tapi proof
palsu (`vec![1,2,3]`, nol, <32 byte) tetap invalid. Tidak ada klaim
privasi ZK.

Lootbox: `POST /gamefi/lootbox/open` mencatat pembelian + commitment
`sha256(secret)` di height pembelian (bentuk respons berubah jadi
objek pending); `POST /gamefi/lootbox/claim` setelah blok
`purchase_height+2` final menurunkan rarity dari
`sha256("nusa-lootbox:v1:{purchase_id}:{commitment}:{reveal_block_hash}:{secret}")`
— hasil tidak diketahui/digrind saat beli. Sisa pengaruh proposer
(bias isi blok/withholding) terdokumentasi; ini bukan VRF/beacon.
Harga lootbox belum ditagih, reward NFT saja.

## 10. Wallet terenkripsi + explorer histori

Wallet (`wallet-app/`, Node ≥18 zero-dependency): keyfile v2
terenkripsi **scrypt (N=65536,r=8,p=1) + AES-256-GCM**, salt+IV acak,
address/pubkey metadata terikat sebagai AAD, parameter KDF divalidasi
range-nya. Password via env `NUSA_WALLET_PASSWORD` atau prompt
no-echo TTY; create/import terenkripsi default (`--plaintext` dengan
warning keras); perintah signing mendekripsi in-memory, password
salah gagal bersih sebelum akses jaringan; `migrate` v1→v2 verifikasi
alamat tidak berubah sebelum overwrite. Read-only tanpa password.
Belum ada mnemonic/HD/hardware/PQ (PQ butuh dukungan node dulu).
`.gitignore` kini mencakup `nusa-wallet-key.json` / `*-key.json`.

Explorer: node `GET /explorer/block/{height}` (tx + module ops) dan
`GET /explorer/address/{addr}/history` (JSON error 404/400, tidak
pernah 404 plain); backend Go memproxy ke `/api/blocks/{height}/txs`
dan `/api/address/{addr}/history` dengan degradasi 502 yang jujur
bila endpoint node absen; frontend satu file menampilkan tabel tx/op
blok dan histori alamat. Histori tidak di-cache; cap 200 entri.

Dokumen klaim lama (`INTEGRATION_STATUS.md`, `PROJECT_COMPLETE.md`,
`TEST_RESULTS_*.md`, `docs/API.md`) diberi banner SUPERSEDED;
README/CHANGELOG diperbarui ke keadaan jujur fase 5.

## Bukti acceptance (12 Des 2026, sandbox lokal)

- `scripts/acceptance_phase5.py` — **42/42 PASS**: oracle median 1,25
  dari 2 oracle di node berbeda; non-operator 403; leg token DEX
  (alice DEMO 3000→2000 add, bob 2000→1900 swap, terkonvergensi 3
  node); lending borrow + stablecoin mint memakai median oracle
  (harga caller 999 diabaikan, `price_source: oracle:median`); bridge
  mint 1 tanda tangan ditolak, 2-of-2 sukses, burn/unlock mengkredit
  tepat jumlah terkunci; validator stake tereplikasi; privacy 501;
  proof zkVM palsu ditolak; 3 node identik height/hash/state
  hash/saldo; explorer blok+histori cocok data node, blok tak dikenal
  404 JSON; val3 mati → final 2-of-3 → restart sync identik + receipt
  terquery di node rejoin; proposer tamper post-state hash
  (`NUSA_TAMPER_POST_STATE_HASH=1`) ditolak validator (log mismatch),
  chain lanjut + konvergen, val1 bersih rejoin identik.
- zkVM E2E: contoh host prover release menghasilkan proof 22.946 byte
  (prove 28 ms), node `/zkvm/verify` menerima (valid, 4–5 ms debug),
  tamper 1 byte ditolak, public input salah ditolak.
- Wallet E2E lawan node: create terenkripsi → faucet → balance →
  send terkonfirmasi blok 1; password salah exit 1 sebelum jaringan.
  Explorer backend: status/blok txs/histori alamat cocok tip node.
- Regresi: `scripts/acceptance_phase4.py` **42/42** (ekspektasi
  disesuaikan: op oracle sebelum stablecoin mint; saldo DEMO bob
  1900/2400 karena leg token swap sekarang mendebit beneran),
  `scripts/acceptance_phase3.py` **21/21**, `cargo test` **151
  passed, 0 failed, 2 ignored** (fase 4: 119), `cargo build` sukses,
  `node wallet-app/test.mjs` lolos, `go vet` + `go test`
  explorer-backend lolos.

## Env baru (harus identik di semua validator)

`OPERATOR_ADDRESSES`, `ORACLE_ADDRESSES`, `ORACLE_STALE_SECS=300`,
`BRIDGE_THRESHOLD=2`, `ORACLE_ALLOW_ENV_PRICE` (default mati),
`EPOCH_BLOCKS=100`, `MIN_VALIDATOR_STAKE=1000000000000`,
`UNBONDING_BLOCKS=10`, `SLASH_PERCENT=50`,
`MODULE_RECEIPT_RETENTION_BLOCKS=0`,
`ENABLE_EXPERIMENTAL_PRIVACY_ZKVM` (default mati). Test-only:
`NUSA_TAMPER_POST_STATE_HASH`, `NUSA_FAIL_APPLY_AT`.

## Sisa jujur fase 6

Crash-mid-apply belum atomik penuh; snapshot rollback O(semua tabel)
dan spekulasi ~3× eksekusi; mutasi lokal konkuren belum terkunci;
oracle hanya NUSA tanpa slashing submission; valuasi token lending
$1/raw-unit; bridge tanpa light client chain sumber; NUSD ledger
internal, rebalance harga pasar masih dari pemanggil; lootbox harga
belum ditagih + bias proposer residual; privacy belum ada; zkVM
straight-line accumulator saja, assertion O(panjang trace), proving
di node mengekspos witness; staking equal-weight, belum unsuspend;
wallet tanpa mnemonic/PQ; explorer tanpa cache/pagination/search;
role operator belum ada rotasi multisig.
