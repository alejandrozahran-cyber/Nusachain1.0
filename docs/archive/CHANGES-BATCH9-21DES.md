# Batch 9 — CI lengkap + boot test Postgres + proposal RPC upgrade + ABI params (21 Dec 2026)

Zahran approved 07:12 WIB after execution-risk disclosure: "Setuju brk aman".
Head before: `633fb00` (batch 8, Rust 482 passed / 0 failed / 7 ignored).

## 1. CI lengkap (`.github/workflows/ci.yml`, `docker/Dockerfile`)

6 jobs: `cargo test --workspace --locked` (sebelumnya tanpa
`--workspace`, suite l2-vm + pq-ffi diam-diam terlewat); Go matrix
explorer-backend + l1-core + kms (`go vet` + `go test ./...`);
Python l3-ai (3.11, install requirements, unittest discover); Node
suites + web3-client + monitoring; docker build matrix 4 Dockerfile
(build-only); boot-test Postgres dengan service `postgres:16-alpine`.

Verified locally per command: cargo workspace green (below); Go vet +
test green ketiganya (go1.23.4 user-space; CI pin 1.21 sesuai go.mod);
Python l3-ai 49 tests OK dengan deps; Node 9 syntax check + 6 suite OK.
Docker build TIDAK terverifikasi lokal (tidak ada Docker di VM) — cek
statis menemukan `docker/Dockerfile` rusak: tidak ada
`COPY pq-ffi/ ./pq-ffi/` padahal pq-ffi workspace member, simulasi isi
image gagal `cargo fetch` exit 101. Diperbaiki di batch ini
(+ `cargo fetch --locked`). Bukti hijau GitHub Actions menyusul setelah
push; jangan klaim CI hijau sebelum run-nya terlihat.

## 2. Boot test Postgres (`scripts/boot_test_postgres.py`)

Script repeatable stdlib-only (pgserver opsional buat Postgres
user-space lokal; di CI pakai DATABASE_URL service container).
Lulus nyata lokal (`--governance-test`, exit 0): health OK, genesis
height 0, faucet, transfer native Ed25519 bertanda tangan,
`produce_block` height 0→1, restart node di DB sama: tip hash dan
saldo persisten, transfer lanjut height 1→2, test escrow governance
PG (`pg_governance_cancel_refunds_escrow_proposer_only`) lulus.
Tanpa Postgres/binary: `BLOCKED` exit 2, bukan pass palsu;
DATABASE_URL non-lokal ditolak tanpa `--allow-remote-db`.
Catatan: producer tidak membuat blok kosong; URI socket pgserver
ditolak sqlx, script restart cluster via pg_ctl TCP 127.0.0.1.

## 3. Proposal RPC upgrade (`src/rpc/upgrade.rs`)

- `GET /upgrade/status` read-only: versi/skema/checksum, pending,
  admin pubkey, enabled.
- `POST /upgrade/propose {new_version, new_schema_version, signature}`
  — Ed25519 verify_strict admin atas payload kanonik batch 6.
- `POST /upgrade/execute {signature, current_state_hex?,
  migrated_state_hex?}` — payload domain-separated mengikat proposal
  pending + checksum state migrasi; persist atomik via
  `execute_and_persist`.
- Fail-closed: tanpa admin pubkey semua endpoint 503; salah kunci /
  tamper 403; malformed 400; konflik 409. 6 tes baru termasuk warp
  HTTP dan persistensi file persis.
- Batas jujur: belum ada registry snapshot/migrasi in-node, execute
  atas snapshot yang disajikan admin (checksum-bound); pending
  proposal in-memory, restart = propose ulang.

## 4. ABI params kontrak (`src/core/abi.rs`, `contract.rs`, `vm/wasm.rs`)

Typed ABI v1 little-endian terdokumentasi di header `abi.rs`: tipe
u64/i64/bool/string/bytes/address, registrasi deploy-time
(`ContractAbi` JSON), calldata kanonik `[0x01][nama][argc][arg
bertag]`, return blob bertag, trailing/tag asing/bool invalid/
length berlebih ditolak, limit 64 method/32 param/64KiB/256KiB.
WASM membaca calldata via host import `nusa.input_len/input_read`
(pola flashloan callback_data); import lain ditolak saat deploy.
Backward compat: kontrak zero-param persis sama; params tanpa ABI
tetap ditolak jujur. RPC: deploy terima field opsional `abi`, call
terima `args` JSON array (typed) atau `params` hex calldata lama,
`GET /v1/contract/abi/{address}`. E2E fixture WASM `add(u64,u64)->u64`
teruji 40+2=42, JSON 100+23=123, raw calldata 7+8=15.
Registry kontrak+ABI tetap in-memory (gap lama).

## Tests

- `cargo test --workspace --locked`: **504 passed / 0 failed /
  7 ignored** (146+322+17+10+2+7; baseline 482).
- Go vet+test 3 modul hijau; Python l3-ai 49 OK; Node 6 suite OK.
- Boot test Postgres lulus nyata lokal (di atas).
- Secret scan diff bersih.

## Sisa antrean

GameFi achievement (aturan Zahran), persistensi registry kontrak,
hard cap/vesting, miner PoW, provider verifikasi UBI, bridge
withdraw/vault vs deposit-only, EVM vs WASM-only, testnet publik +
validator independen, audit eksternal, bukti CI hijau di GitHub
Actions, empat gerbang publikasi.
