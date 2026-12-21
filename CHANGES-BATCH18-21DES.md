# Batch 18 — 21 Desember 2026

Roadmap 2.9 sisa: WAT coverage auditor kontrak L3 yang sebelumnya
minimal. Arsitektur tidak berubah; testnet/watchdog/tunnel tetap OFF;
cap suplai native 19.000.000 NUSA tidak tersentuh; tidak ada item
keputusan yang dikerjakan. Rust tidak disentuh (hanya
`l3-ai/src/auditor.py` + tesnya).

## Inspeksi awal

Sebelum batch ini jalur WAT hanya dua regex (NUSA101 memory tanpa
maksimum, NUSA102 global mutabel ter-export) di atas teks yang
di-strip dengan aturan komentar/string Solidity — salah untuk WAT:
komentar `;;` dan blok bersarang `(; ;)` tidak dikenal (pola di dalam
komentar bisa false-positive), escape string `\6e` tidak didekode
(nama export `mi\6et` = `mint` lolos), import/start/elem/data/table/
call_indirect/loop sama sekali tidak dianalisis, confidence flat 50,
dan WAT malformed (kurung tak seimbang, field tak dikenal) tetap
dilaporkan `analyzed=True` — fail-open.

## Yang dikerjakan

Parser s-expression WAT nyata + model struktural:

- Tokenizer WAT benar: komentar `;;`, blok `(; ;)` bersarang, string
  dengan escape `\t\n\r\"\'\\`, `\hh`, `\u{...}` (byte data dihitung
  persis), batas nesting 256 (input dalam → fail-closed, bukan crash).
- Model: type (termasuk `rec`/GC sebagai partial), import (bentuk
  `(import ...)` dan inline `(func (import ...))`), func defined/
  imported, memory (defined/imported/inline-data/memory64/shared),
  table (termasuk inline elem), global (mut/immutable, initializer
  di-scan), export (inline + terpisah, resolusi `$id` dan indeks
  numerik), start, elem (active/passive/declare, `(item (ref.func))`),
  data (active/passive, `(memory $m)`), tag (partial).
- Instruksi plain dan folded, block/loop/if/try bersarang dengan
  label, `br_table`, `call_indirect`/`call_ref`/`return_call*`,
  operasi numerik/SIMD/atomics dikenali untuk coverage; call graph
  transitif (mutasi dan panggilan eksternal lewat helper internal).
- Ground truth host import dari `src/vm/wasm.rs`: kontrak hanya boleh
  import `nusa.input_len/input_read/storage_*`, borrower flash-loan
  hanya `nusa.balance/loan_amount/fee_amount/repay_amount/transfer/
  callback_data_len/callback_data/flash_loan`, signature persis.

Aturan WAT sekarang NUSA101–113:

- 101 memory tanpa maksimum (defined/imported/inline-data) atau
  maksimum sangat besar (>1024 halaman).
- 102 global ter-export (mutabel medium, immutable low) via export
  inline/terpisah/indeks numerik.
- 103 import di luar allowlist `nusa.*` (nama sensitif seperti
  `selfdestruct`/`mint`/`kill` = high), signature `nusa.*` tak cocok,
  import memory/table/global host-controlled.
- 104 fungsi ter-export bernama sensitif (termasuk hasil decode
  escape, camelCase, `$id` sensitif, dan fungsi yang reachable lewat
  elem table ter-export) yang mutasi state tanpa cek caller/owner
  yang hasilnya benar-benar dipakai sebelum mutasi pertama. Entrypoint
  `nusa_execute`/`run`/`_start`/`on_flash_loan` dikecualikan.
- 105 tulis state setelah panggilan eksternal bernilai/unknown/
  indirect (CEI/reentrancy shape; `transfer` = high). Panggilan host
  baca/storage yang tidak bisa callback dan cek auth dikecualikan.
- 106 hasil call/`memory.grow` langsung di-`drop` tanpa dicek
  (status host -1/-2, grow -1).
- 107 `call_indirect` (medium bila table ter-export/imported),
  `call_ref` medium.
- 108 table ter-export (medium bila dipakai call_indirect).
- 109 start function dengan side effect saat instansiasi.
- 110 loop repeat tanpa syarat tanpa exit efektif, termasuk exit
  `br_if` berkonstanta false dan repeat `br_if` berkonstanta true,
  label bernama maupun kedalaman numerik, plain maupun folded.
- 111 segmen data/elem aktif melebihi minimum memory/table
  (instansiasi trap).
- 112 import host yang butuh exported `"memory"` tapi tidak ada.
- 113 konstruk dikenal tapi hanya partial (GC/rec/tag) dan opcode tak
  dikenal — menurunkan confidence, tidak disembunyikan.

Fail-closed diperkuat, tidak dilemahkan: kurung tak seimbang, string/
komentar tak tertutup, field modul tak dikenal, referensi tak
terdefinisi, `$id`/nama export duplikat, `(module binary/quote ...)`,
dan nesting terlalu dalam → `analyzed=False`, `is_safe=False`,
confidence 10, NUSA000 — sambil tetap melaporkan temuan aturan yang
sudah ketemu (malformed + berbahaya tetap ter-flag). Deteksi WAT kini
hanya `(module ...)` di awal setelah komentar WAT, jadi file Solidity
yang menyebut `(module` di komentar tidak salah jalur.

Confidence WAT tidak lagi flat: `20 + 50 × coverage` (fraksi field
modul dikenal + fraksi instruksi dikenal), cap 70, deklarasi tanpa
body cap 45, partial mengurangi. Heuristik tetap bukan bukti —
rekomendasi "bukan proof of safety" yang sudah ada dipertahankan.

## Tes

- Corpus auditor 33 → 60 tes (`test_contract_auditor.py`): 27 tes WAT
  baru — modul Nusa aman, pola di komentar/data-string diabaikan, loop
  plain/folded aman, SIMD/numerik dikenal, import unknown/sensitif/
  escape/inline, mismatch signature, memory hilang, obfuscation nama
  sensitif (escape/camelCase/$id/nested/helper transitif/storage),
  auth-drop tetap flag, elem-reachable via table ter-export, CEI
  transfer vs storage aman, unchecked return/grow, call_ref, start,
  loop tak berujung 5 bentuk, segmen OOB, confidence coverage, dan
  13 bentuk malformed fail-closed + malformed-berbahaya + nesting
  dalam.
- Full suite l3-ai: 76 tes OK (unittest, venv lokal PyNaCl/blake3/
  pydantic; CI memasang requirements penuh).
- Fuzz mutasi ad-hoc 3000 kasus atas modul WAT contoh: 0 crash,
  invariant `is_safe ⇒ analyzed` dan skor dalam [0,100] selalu pegang.
- Rust tidak disentuh, cargo tidak dijalankan.

## Sisa jujur

- Ini tetap heuristik statik: access control di sisi host / identitas
  caller yang tidak terlihat modul tidak dimodelkan; nama sensitif
  adalah sinyal, bukan bukti (fungsi `inc` yang mutasi global tidak
  di-flag; `settings`/`minted` sengaja tidak di-flag).
- GC/rec/tag dan exception handling hanya partial (NUSA113 +
  confidence turun); validasi tipe penuh (stack typing, kecocokan
  blocktype, urutan global initializer) tidak dilakukan — modul yang
  lolos auditor belum tentu valid WASM, dan sebaliknya temuan bukan
  vonis keamanan.
- Confidence cap 70 disengaja: coverage parser bukan bukti keamanan.
