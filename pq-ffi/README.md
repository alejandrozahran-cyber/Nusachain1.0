# pq-ffi — `nusa-pq-ffi` / `libnusa_pq`

C FFI for detached signatures, revived from `archive/pq-ffi/` (Wave 1
quarantine, audit C6) as a real workspace member with tests, a C
header and a runnable consumer example. The original quarantine
reason — orphan crate, zero tests, no consumer — is addressed by:
workspace membership, the test suite in `src/lib.rs`, and
`examples/pq_roundtrip.rs`, which calls the exported C ABI exactly as
an external (C/Flutter) consumer would. There is still no in-repo
production consumer (no Dart/Flutter wallet in this repo); the crate
is a tested library surface, not wired into the node. Do not claim
otherwise.

## Schemes

| Scheme name | Public key | Secret key | Signature |
|---|---:|---:|---:|
| `ed25519` (dedicated functions) | 32 B | 32 B (seed) | 64 B |
| `ml-dsa-44` | 1312 B | 32 B (seed) | 2420 B |
| `ml-dsa-65` | 1952 B | 32 B (seed) | 3309 B |
| `ml-dsa-87` | 2592 B | 32 B (seed) | 4627 B |
| `sphincs+-sha2-128f-simple` | 32 B | 64 B | 17088 B |
| `sphincs+-sha2-128s-simple` | 32 B | 64 B | 7856 B |
| `sphincs+-sha2-192f-simple` | 48 B | 96 B | 35664 B |
| `sphincs+-sha2-192s-simple` | 48 B | 96 B | 16224 B |
| `sphincs+-sha2-256f-simple` | 64 B | 128 B | 49856 B |
| `sphincs+-sha2-256s-simple` | 64 B | 128 B | 29792 B |

Scheme names are case-insensitive. Ed25519 has dedicated functions
(`nusa_ed25519_keypair`, `nusa_ed25519_public_from_seed`,
`nusa_ed25519_sign`, `nusa_ed25519_verify`); its private key is the
32-byte seed. PQ schemes use `nusa_pq_keypair` / `nusa_pq_sign` /
`nusa_pq_verify` with the scheme name above.

### Honesty notes

- **ML-DSA (FIPS 204):** all three parameter sets use the shared
  pinned fips204 implementation, pure mode, empty context. Private
  key bytes store a 32-byte key-generation seed (not an expanded key).
  Old Dilithium schemes, including AES aliases, are rejected.
- **SPHINCS+ is not SLH-DSA:** the older PQClean scheme remains separate.
- **SPHINCS+ status:** all six SHA2 variants above are compiled in;
  `sphincs+-sha2-128f-simple` is covered by a roundtrip + tamper test
  and by the example. The other five share the same generic code path
  but are not individually roundtrip-tested (the `s` variants are
  slow to sign). Treat them as available-but-less-verified.
- Secret keys are returned as raw bytes to the caller; storage,
  zeroization and side-channel hygiene of the caller are out of scope
  for this FFI.

## Buffer protocol

Every output buffer follows the same protocol:

1. Caller allocates the buffer and sets `*<name>_len` to its capacity.
2. On `NUSA_PQ_OK` (0), `*<name>_len` holds the actual length written.
3. On `NUSA_PQ_BUFFER_TOO_SMALL` (3), `*<name>_len` holds the
   **required** length and the data buffer is left untouched — resize
   and retry. Keypair calls check both buffers before writing either
   and report both required lengths. For known schemes, capacity checks
   happen before key generation or signing work (after input validation
   on signing paths); a size query does not use entropy or compute a
   signature. A sufficiently sized retry still performs the full operation.

Input pointers must be valid for their declared length. A message
pointer may be `NULL` only when its length is 0 (empty message).
Scheme pointers must be NUL-terminated C strings. Panics are caught
at the FFI boundary and returned as `NUSA_PQ_INTERNAL_ERROR` rather
than unwinding into C.

Ed25519 detached verification uses Dalek strict verification (including
small-order public key and signature-point rejection). This does not
change key generation, signing, the C ABI, or node consensus.

## Error codes

| Code | Name | Meaning |
|---:|---|---|
| 0 | `NUSA_PQ_OK` | Success (for verify: signature valid) |
| 1 | `NUSA_PQ_NULL_PTR` | Null pointer where not allowed |
| 2 | `NUSA_PQ_UNSUPPORTED_SCHEME` | Unknown scheme name (incl. `-aes`) |
| 3 | `NUSA_PQ_BUFFER_TOO_SMALL` | Output buffer too small; required size written to `*_len` |
| 4 | `NUSA_PQ_INVALID_KEY` | Key/signature length wrong for the scheme |
| 5 | `NUSA_PQ_SIGN_FAILED` | Reserved; signing currently cannot fail this way |
| 6 | `NUSA_PQ_VERIFY_FAILED` | Signature does not verify |
| 7 | `NUSA_PQ_INTERNAL_ERROR` | Panic caught at the FFI boundary |

## Build / test / consumer example

```sh
cargo test -p nusa-pq-ffi --locked
cargo run  -p nusa-pq-ffi --example pq_roundtrip
cargo build -p nusa-pq-ffi --release   # target/release/libnusa_pq.so (+ rlib)
```

C consumers include `include/nusa_pq.h` and link `libnusa_pq`
(`crate-type = ["cdylib", "rlib"]`, so Rust consumers and the example
link the same exported symbols through the rlib).

## Operator CLI output files

`nusa-pq-tool keygen` requires two distinct, fresh output paths in an
existing trusted directory. `sign` also requires a fresh signature path,
even when repeating a signature operation. Existing regular files,
hard links, and dangling or non-dangling output symlinks are refused;
each output is created with non-overwriting creation semantics. Key
generation is not an atomic two-file transaction: if writing the public
key fails after the new private file was created, the CLI reports that
the private file remains and does not erase it. Do not discard key files
or reuse paths automatically. On Unix, new secret files use mode 0600.
These protections do not make an attacker-controlled directory safe or
replace an operator backup/recovery procedure. This CLI does not enable
any cryptographic scheme in consensus.

Signing and verification read only bounded regular input files (key
8 KiB, signature 64 KiB, message 32 MiB); terminal symlinks, devices and
FIFOs are refused. Unix secret inputs must be owner-private and singly
linked; the CLI does not automatically chmod, migrate or delete any
legacy key. Use trusted directories: these guards are not a sandbox
against a hostile local owner or filesystem.
