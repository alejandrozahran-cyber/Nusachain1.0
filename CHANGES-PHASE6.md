# Phase 6 — atomic apply, zkVM v2, shielded pool, weighted staking, oracle v2, bridge light client

12 Desember 2026. Di atas fase 5 `f108f26c`. Scope: tutup celah
jujur fase 5 — apply satu transaksi DB + crash test, zkVM
branch/loop/memory, privacy fixed-denomination shielded pool,
stake-weighted voting, oracle multi-asset + slashing, bridge light
client (chain eksternal uji), NUSD token nyata, lootbox berbayar,
wallet BIP39. Lokal saja, tidak ada deploy publik.

## 1. Atomic block apply (satu transaksi Postgres)

Ambient transaction di `WorldState`: `begin_ambient_tx()` membuka
satu transaksi PG nyata; semua query WorldState (termasuk dispatch
loopback HTTP handler modul, yang memegang clone WorldState yang
sama) berjalan di transaksi itu. Unit multi-query memakai SAVEPOINT
di dalam transaksi blok, jadi kegagalan handler tidak meracuni
transaksi blok (receipt gagal tetap deterministik). Spekulasi
post-state-hash = transaksi yang sama, selalu rollback — nol write
bocor. Snapshot/rollback O(semua tabel) fase 5 tidak lagi dipakai
di jalur apply/spekulasi (tetap ada sebagai utilitas legacy/test).
Sequence serial (governance/unbonding) di-reset di awal transaksi
agar id deterministik antar node. Governance handler dimigrasikan
dari raw `pool()` ke `with_db_unit` — tidak ada lagi write di luar
transaksi blok. Mutasi lokal-saja (faucet, wasm/zkvm/privacy lokal,
persist eksternal) diserialisasi dengan `local_mutation_guard()`
terhadap apply, menutup race fase 5.

Hook tes (default mati): `NUSA_CRASH_APPLY_AT=after_ops|
after_block_insert|before_commit|after_commit` (abort proses),
`NUSA_PAUSE_APPLY_AT` + `NUSA_PAUSE_APPLY_MS` (sleep di dalam apply
untuk kill -9 eksternal), varian `*_SPECULATIVE_*` sama.
`NUSA_LOG_APPLY_TIMING=1` untuk log timing.

Latency terukur (PG16 lokal, debug, VM bersama, 10rb akun +
10rb receipt + 9 blob modul 4KB): snapshot fase 5 704ms / restore
5.193ms → begin+rollback fase 6 **6,8ms**; apply 100 op 794ms →
**202ms**; spekulasi 100 op 2.923ms → **285ms**.

Jujur: state handler in-memory selama eksekusi terlihat spekulatif
(direkonsiliasi saat rollback/commit/restart, bukan transaksional
sendiri); jalur miner belum dalam transaksi blok; backend memory
(test/dev) masih clone-state untuk rollback; read eksternal bisa
melihat state spekulatif belum commit selama apply.

## 2. zkVM v2 (branch + loop + memory)

winterfell STARK, program v1/id/proof tidak berubah. v2 menambah
opcode 12–23: `JMP, JZ, JNZ, LOAD, STORE, HALT, ADDM, SUBM, MULM,
SETADDR, LOADIND, STOREIND`. Batas: program ≤64 instruksi, 32 sel
memory, ≤4096 step, target jump di dalam program. Trace 59 kolom,
65 constraint: binding instruksi via multilinear extension tabel
program publik di pc-bits boolean (trace curang tidak bisa
mengarang instruksi/pc), persamaan transisi pc, flag branch
dipaksa `acc·z=0, acc·w+z=1`, sel memory hanya berubah via
STORE/STOREIND ke alamat yang terikat operand/register alamat,
boundary assertion pc=0/input/output dan baris terakhir
`HALT, acc=output`. Sel memory awal bisa publik/privat per mask
(witness multi-elemen). Endpoint `/zkvm/execute|prove|verify`
menerima `"version":1|2` (absen = inferensi dari opcode);
`/zkvm/stats` mengekspos ISA v2.

Proving lokal: `cargo run --bin zkvm_prove -- demo-fib`,
`prove|execute --program f.json [--version 1|2] --private-input N
--public-inputs a,b,c,d [--initial-mem f] [--public-mem-mask …]`,
output JSON siap POST ke `/zkvm/verify` — witness tidak perlu
dikirim ke node.

Terukur: Fibonacci 25 iterasi (loop+branch+memory, 331 step,
seed privat): **proof 51.656 byte, prove 121ms release
(~1,6–2,5s debug), verify ~1ms release (5ms debug di node)**,
output 121393. Tamper/wrong output/wrong public mem/wrong
program/proof palsu ditolak (test + acceptance).

Jujur: bukan RISC-V/EVM; program ≤64 instruksi; prover debug bisa
panic pada trace degenerat tertentu (acc konstan/tidak pernah nol)
karena exact-degree check winterfell — proving release dan
verifikasi tidak terpengaruh.

## 3. Shielded pool fixed-denomination (privacy terbatas, jujur)

Deposit denominasi tetap (default 1 NUSA =
`SHIELDED_DENOMINATION_BASE_UNITS=1000000000000`) ke escrow
`system:shielded-pool` dengan commitment; withdraw ke recipient
baru dengan nullifier + proof zkVM v2 pengetahuan secret yang
commitment-nya ada di Merkle tree (depth 10, kapasitas 1024,
root historis diterima), terikat root/nullifier/recipient.
Double-spend ditolak via nullifier set. Tereplikasi sebagai module
op (`shielded/deposit` actor=depositor; `shielded/withdraw` siapa
pun boleh relay, proof mengikat recipient), snapshot
`module_state` key `shielded`, root identik antar validator.

Konstruksi: secret 2 elemen field Goldilocks;
`H(a,b)=((a+C1)²+b)²+C2`, commitment/nullifier polinomial domain-
separated sejenis — dipilih karena bisa dibuktikan di zkVM v2
(guest 55 instruksi, 355 step). Withdraw proof **51.399 byte,
prove lokal ~1,5s debug (~290ms release), verify 8ms debug**.
CLI: `zkvm_prove shielded-deposit [--secret-hex <16 byte hex>]`,
`shielded-withdraw --secret-hex … --path path.json --recipient
addr`; `GET /shielded/root|path/{index}|stats`.

**Batasan jujur:** ini unlinkability denominasi tetap saja —
bukan shielded transfer umum, bukan amount privacy. Hash aljabar
2-round custom, belum diaudit; output satu elemen Goldilocks ⇒
batas collision birthday ~2³², kelas demo/research, bukan privacy
produksi. Anonymity set = deposit di pool (≤1024, penuh = berhenti,
belum rotasi epoch); korelasi timing berlaku; secret adalah bearer
credential (~126-bit); recipient tidak divalidasi bech32.
Endpoint legacy `/privacy/*` tetap 501.

## 4. Stake-weighted voting + unsuspend

Quorum prevote/precommit/sync ditimbang stake epoch-snapshot:
threshold `floor(2t/3)+1` (strict >2/3 dari total weight aktif;
validator tersuspend dikeluarkan dari tally dan total). Weights
direkam di `validator_epochs.weights` saat batas epoch di dalam
transaksi blok; epoch 0 / stake sama rata = fallback count
`ceil(2n/3)` fase 3–5. `/p2p/status` mengekspos
`validator_weights`, `suspended_validators`, `weighted_quorum`,
`total_weight`, `quorum_threshold_weight`.
`POST /validator/unsuspend {"validator","operator"}` operator-only:
butuh status suspended + `height >= suspended_at +
UNSUSPEND_COOLDOWN_BLOCKS` (default 1000) + stake ≥ minimum;
aktif efektif epoch berikutnya. Unstake saat suspended ditolak
(stake terkunci). Acceptance: weights 60/20/20 — minority 40/100
tidak bisa final (op pending 202, height diam), val1 kembali op
final; 80/100 final tanpa val3.

Jujur: proposer rotation tetap round-robin (bukan weighted);
suspension/unsuspend efektif epoch berikutnya; weights tidak masuk
module state hash (fungsi deterministik dari stake yang ter-hash).

## 5. Oracle v2 + slashing

Multi-asset: median per simbol (normalisasi `0xTOKEN_DEMO`→`DEMO`),
`GET /oracle/price?asset=SYM`, staleness per asset
(`ORACLE_STALE_SECS_<ASSET>`). Submission menyimpang >
`ORACLE_MAX_DEVIATION_PCT` (default 10) dari median segar oracle
lain (butuh ≥ `ORACLE_DEVIATION_MIN_OBSERVATIONS`, default 2)
ditolak, tidak dimasukkan median, dan dicatat sebagai slash
evidence tereplikasi (`GET /oracle/evidence`).
`POST /validator/slash-oracle` memverifikasi envelope submission
asli (signer/pubkey/nonce/timestamp/signature + body JSON persis),
harga/asset/timestamp cocok evidence, deviasi dihitung ulang, dan
evidence ada persis di snapshot oracle tereplikasi (reporter tidak
bisa mengarang median), lalu slash 50% + suspend via jalur
existing, dedupe `evidence_id`. Lending valuasi token memakai
harga oracle (placeholder $1/raw-unit mati; desimal token diasumsikan
12 — registry belum punya metadata desimal); harga hilang/basi =
operasi gagal menyebut asset-nya.

Jujur: guard deviasi bisa menolak first-mover jujur saat crash
pasar >10% beneran; feed 2 oracle tidak pernah dijudge; submission
tanpa timestamp tidak bisa di-slash (fail closed); kebenaran
ekonomi median tidak diverifikasi; oracle tanpa stake tidak bisa
di-slash.

## 6. Bridge light client (chain eksternal uji)

Header eksternal `{height, prev_hash, events_root, timestamp,
signatures[]}`, hash/signature/leaf/node sha256 domain-separated
`nusa-ext-*:v1`, Merkle inclusion proof (promote-unpaired).
Checkpoint tepercaya via env `BRIDGE_EXTERNAL_CHAIN_ID`,
`BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT/HASH/VALIDATORS` (pubkey
Ed25519 0x), `BRIDGE_EXTERNAL_THRESHOLD` (default 2),
`BRIDGE_REQUIRE_LIGHT_CLIENT=1` fail-closed; config parsial =
panic startup (fail-fast, bukan diam-diam downgrade). Mint dengan
checkpoint terkonfigurasi wajib bundle `light_client{headers[],
event, merkle_proof[], event_height?}`: kontinuitas header dari
checkpoint, ≥threshold signature validator checkpoint per header,
inclusion event lock yang cocok persis claim
(id/recipient/amount/source_chain), plus threshold co-signature
fase 5 tetap wajib. Helper test chain di `bridge.rs`.

**Jujur: ini bukan light client Ethereum/chain nyata** — format
header chain uji yang kami definisikan; wrapped mint tetap
pembukuan (tidak ada kredit saldo wrapped token); unlock belum
digate light client.

## 7. NUSD token nyata + lootbox berbayar

NUSD adalah ERC20 TokenRegistry `0xTOKEN_NUSD` (supply cap ke
reserve `system:stablecoin:nusd_reserve`; mint = reserve→user,
burn = user→reserve, rebalance expand/contract lewat reserve,
liquidation memulihkan NUSD sampai utang, shortfall tetap
beredar). Collateral multi-asset: `collateral_asset` +
`collateral_amount`, token dinilai harga oracle, escrow per asset;
satu asset collateral per posisi. Lootbox: `open` menagih `price`
player → prize pool `system:gamefi:lootbox:{box_id}` (saldo kurang
= ditolak bersih), claim membayar hadiah rarity (% harga) dari
pool, dibatasi saldo pool; commit + future-block-hash fase 5 tetap.

## 8. Wallet BIP39

Mnemonic BIP39 English resmi (wordlist terverifikasi hash-nya),
generate 12/24, import 12–24 dengan validasi checksum, seed
PBKDF2-HMAC-SHA512 standar, derivasi SLIP-0010 hardened
`m/44'/1313376900'/account'/0'` (coin type = chain_id,
**unregistered/private** — wallet BIP39 generik tidak menurunkan
alamat ini). Keyfile terenkripsi fase 5 tetap (hanya seed turunan
yang disimpan, mnemonic tidak pernah). `create [--words 12|24]
[--account N] [--out FILE]`, `create --no-mnemonic` legacy,
`import-mnemonic [--account N] [--out FILE]` (prompt lebih aman;
env/`--mnemonic` bisa bocor). Passphrase BIP39 opsional via env
saja. Zero-dependency dipertahankan.

PQ wallet **tidak dilakukan**: `@noble/post-quantum` ML-DSA-44
(FIPS 204) terbukti tidak kompatibel verifikasi dengan
Dilithium2 pre-standard node (`pqcrypto-dilithium`) — signature
satu sama lain ditolak; lib WASM lain parameter-set-nya salah/
tidak terawat. Jalur ke depan: migrasi node ke FIPS 204 ML-DSA-44.
Tidak ada PQ palsu.

## Bukti acceptance (12 Des 2026, sandbox lokal)

- `scripts/acceptance_phase6.py` — **57/57 PASS**: stake 60/20/20;
  oracle NUSA median 1,25 + DEMO 2,0; collateral DEMO terdebit
  1000; borrow oracle-priced; NUSD balance 833.333.333.333 di
  registry val3; shielded deposit→path val2→withdraw lokal-prove
  (1.548ms debug, proof 51.399B, verify 8ms) kredit bob tepat
  1 NUSA, double-spend ditolak nullifier, root identik 3 node;
  zkVM v2 fib proof 51.656B terverifikasi node, tamper ditolak;
  bridge mint tanpa proof ditolak, Merkle tamper ditolak, dengan
  light-client proof sukses `light_client_verified=true`; lootbox
  harga terdebit tepat; 3 node identik height/hash/state hash;
  weights 60/20/20, minority 40 tidak final, val1 kembali final,
  80/100 final tanpa val3, rejoin identik; oracle devian 60%
  ditolak + evidence tereplikasi + slash-oracle sisa stake tepat
  10 NUSA; BIP39 create→import alamat sama; crash
  `NUSA_CRASH_APPLY_AT=before_commit` (exit -6) → restart height 0
  tanpa blok parsial → pending op pulih final tepat sekali.
- Rate E2E jujur: **0,82 module-op/detik** sekuensial (6 op,
  7,3s termasuk tunggu finalisasi, debug build, 3 validator
  lokal) — bukan klaim TPS; bottleneck-nya finalisasi BFT +
  dispatch loopback, bukan eksekusi.
- Regresi: fase 5 **42/42**, fase 4 **42/42**, fase 3 **21/21**,
  `cargo test` **203 passed, 0 failed, 6 ignored** (fase 5: 151),
  `cargo build` sukses, `node wallet-app/test.mjs` lolos,
  `go vet` + `go test` explorer-backend lolos.

## Env baru (harus identik di semua validator)

`SHIELDED_DENOMINATION_BASE_UNITS=1000000000000`,
`ORACLE_MAX_DEVIATION_PCT=10`, `ORACLE_DEVIATION_MIN_OBSERVATIONS=2`,
`ORACLE_STALE_SECS_<ASSET>`, `BRIDGE_EXTERNAL_CHAIN_ID`,
`BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT`, `BRIDGE_EXTERNAL_CHECKPOINT_HASH`,
`BRIDGE_EXTERNAL_VALIDATORS`, `BRIDGE_EXTERNAL_THRESHOLD=2`,
`BRIDGE_REQUIRE_LIGHT_CLIENT=0`, `UNSUSPEND_COOLDOWN_BLOCKS=1000`.
Test-only: `NUSA_CRASH_APPLY_AT`, `NUSA_CRASH_SPECULATIVE_AT`,
`NUSA_PAUSE_APPLY_AT/MS`, `NUSA_PAUSE_SPECULATIVE_AT`,
`NUSA_LOG_APPLY_TIMING`.

## Sisa jujur fase 7

Privacy kelas demo (hash aljabar belum diaudit, ~2³² birthday,
pool 1024 tanpa rotasi, bukan shielded transfer umum); zkVM
program ≤64 instruksi, prover debug degenerat bisa panic; bridge
bukan light client chain nyata, wrapped balance pembukuan, unlock
belum digate; oracle guard deviasi vs crash pasar, desimal token
diasumsi 12; proposer belum weighted; weights tidak di state hash;
state handler in-memory belum transaksional sendiri; miner belum
dalam transaksi blok; wallet tanpa PQ (butuh migrasi node FIPS
204), derivasi mnemonic private; explorer tanpa cache/pagination.
