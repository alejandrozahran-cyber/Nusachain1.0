# Batch 16 — 21 Desember 2026

Roadmap 2.20 (lanjutan batch 14–15): WASM route host storage —
kontrak WASM sekarang punya key-value storage persisten per
kontrak lewat host imports `nusa.storage_*`. Arsitektur tidak
berubah; testnet/watchdog/tunnel tetap OFF; cap suplai native
19.000.000 NUSA tidak tersentuh. Route WASM tetap lokal
(excluded dari replikasi module log, seperti sebelumnya) —
storage-nya node-local, bukan state tereplikasi, dan tidak
diklaim sebaliknya.

## Inspeksi awal

- `src/rpc/wasm.rs` + `src/vm/wasm.rs`: eksekusi stateless,
  satu-satunya host import kontrak reguler `nusa.input_*`.
- `src/core/contract.rs`: field `Contract.storage` sudah ikut
  snapshot/file-store sejak batch 11, tapi tidak ada yang
  menulisnya saat eksekusi.
- Tiga permukaan WASM: `/v1/wasm/*` (bytecode persisten tabel
  `wasm_contracts`), `/wasm/*` (`WasmRpc`, sebelumnya in-memory
  saja — deploy tidak persisten), `/v1/contract/*`
  (`ContractEngine`, snapshot + file store opt-in).

## Yang dikerjakan

- `src/vm/wasm.rs`:
  - Host imports baru (hanya dari module `nusa`, signature persis
    divalidasi di deploy + sebelum eksekusi, sama seperti
    `input_*`; import lain tetap ditolak):
    `storage_len(key_ptr,key_len)->i32` (panjang value / -1),
    `storage_get(key_ptr,key_len,out_ptr)->i32` (byte tertulis /
    -1, tidak menulis apa pun bila gagal),
    `storage_set(key_ptr,key_len,val_ptr,val_len)->i32`
    (0 sukses / -1 invalid-atau-cap, map tidak berubah),
    `storage_delete(key_ptr,key_len)->i32` (1 terhapus / 0 tidak
    ada / -1 invalid). Key/value byte mentah di memory kontrak,
    ter-scope ke kontrak yang sedang eksekusi — tidak ada import
    yang bisa menamai kontrak lain (tanpa cross-contract access).
  - Cap per kontrak: key 1..=256 B, value 0..=4096 B, maks 256
    entri, maks 64 KiB total key+value. Ditegakkan di setiap
    `storage_set`, saat restore snapshot, dan sebelum eksekusi
    (state persisten rusak/kelebihan cap gagal tertutup, tidak
    dipotong diam-diam).
  - Atomisitas: eksekusi berjalan di atas working copy map
    kontrak (`execute_code_with_storage`); caller commit hanya
    setelah seluruh eksekusi sukses. Trap / fuel habis / return
    buruk = working copy dibuang di VM = semua write rollback.
    `execute_code_with_fuel` lama tetap ada sebagai jalur
    stateless eksplisit (storage kosong, write dibuang).
  - `WasmVM` menyimpan storage ter-commit per contract id,
    `storage_snapshot()`/`restore_storage()` JSON deterministik
    (`{"v":1,"contracts":{id:[[key_hex,value_hex],...]}}`, id +
    key terurut; restore parse+validasi penuh dulu, snapshot
    rusak tidak mengubah state), dan
    `registry_snapshot()`/`restore_registry()` (bytecode +
    commitment + storage) untuk route yang deploy-nya belum
    persisten. Deploy baru selalu mulai storage kosong (entri
    yatim dari snapshot tidak diwarisi id yang dipakai ulang);
    id deploy = suffix numerik bebas berikutnya, bukan
    `instances.len()` (setelah load dengan gap id, len() bisa
    menimpa kontrak hidup).
- `src/core/contract.rs` (`/v1/contract/*`): `Contract.storage`
  jadi `BTreeMap<Vec<u8>,Vec<u8>>`; snapshot naik ke v2 (storage
  `[[key_hex,value_hex],...]`), snapshot v1 (key string polos)
  tetap bisa di-restore. Call menjalankan working copy dan
  commit (memori + file store bila dikonfigurasi) hanya setelah
  sukses — untuk typed call setelah return blob juga berhasil
  di-decode, jadi return tidak cocok = write rollback. Gagal
  persist = rollback in-memory + error `Persistence`, bukan
  klaim write durable. Eksekusi diserialisasi (`exec_lock`)
  agar dua call konkuren tidak kehilangan write satu sama lain.
  Wiring registry ini ke daftar module server tetap tidak
  dilakukan (keputusan batch 11 dipertahankan); persistensinya
  snapshot API + file store opt-in.
- `src/rpc/wasm.rs` (`/wasm/*`): `WasmRpc::with_state` —
  registry (bytecode + storage) persisten ke `module_state`
  key `wasm-rpc-registry` setelah deploy dan execute yang
  mengubah storage, di-restore saat boot; gagal persist =
  rollback deploy/commit + error. Execute memegang write lock
  selama eksekusi+commit+persist (atomik). `/wasm/call` sekarang
  benar-benar read-only (sebelumnya diam-diam eksekusi
  stateful): jalan di atas storage ter-commit, write dibuang.
- `src/rpc/server.rs` (`/v1/wasm/*`): execute commit storage +
  persist snapshot ke `module_state` key `wasm-storage`
  (bytecode tetap tabel `wasm_contracts`), rollback in-memory
  bila persist gagal; `load_wasm_from_db` me-restore storage +
  registry `/wasm`, gagal tertutup pada snapshot rusak.
  `wasm/execute` + `v1/wasm/execute` kini masuk
  `needs_local_mutation_guard` (mutasi lokal persisten, tidak
  boleh ikut ambient block transaction); `wasm/call` tidak.
- `src/core/state.rs`: key lokal WASM
  (`LOCAL_ONLY_MODULE_STATE_KEYS`) dikecualikan dari
  `module_state_hash` (jalur in-memory + Postgres) — write
  kontrak lokal tidak boleh terlihat sebagai divergensi state
  tereplikasi ke validator lain, alasan yang sama dengan
  pengecualian auth nonce.
- `src/main.rs`: gagal load kontrak/storage WASM saat boot =
  exit(1) fail-closed (sebelumnya hanya peringatan; melayani
  execute dengan storage kosong bisa menimpa snapshot persisten
  pada write berikutnya).
- Guard deploy/call existing tidak dilemahkan: validasi import
  hanya diperluas ke empat import storage dengan signature
  persis; auth/actor binding route tidak berubah.

## Tes

Baru: 5 di `src/vm/wasm.rs` (set/get/delete lintas eksekusi +
isolasi antar-kontrak; trap + read-only rollback; cap
value/key/kosong/total 64 KiB/entri 256 + overwrite di cap;
snapshot/restore roundtrip deterministik + 5 snapshot rusak
ditolak tanpa perubahan + registry roundtrip; id deploy tidak
menimpa kontrak hidup), 3 di `src/core/contract.rs` (commit
sukses + isolasi + trap rollback + snapshot v2/v1-compat;
typed return mismatch rollback; file-store restart persisten +
gagal persist rollback), 1 di `src/rpc/wasm.rs` (persist
lintas restart `WasmRpc`, call read-only tidak menulis, trap
rollback, isolasi), 1 di `src/core/state.rs` (hash tidak
bergerak oleh row WASM lokal, bergerak oleh row token), plus
spot check `needs_local_mutation_guard` diperbarui.

Hasil: full `cargo test --workspace` hijau — 582 passed / 0 failed / 9 ignored.

## Sisa roadmap 2.20 (jujur)

- Mint/burn fungible menunggu keputusan otoritas (batch 14).
- Stablecoin rebalance masih bookkeeping (belum rebalance nyata).
- Storage WASM node-local per route lokal; belum tereplikasi
  antar-validator (route WASM memang excluded dari module log)
  dan registry `ContractEngine` belum di-wire ke daftar module
  server (keputusan batch 11).
