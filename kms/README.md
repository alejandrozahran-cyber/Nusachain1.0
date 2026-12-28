# kms — ZaraX HD wallet (secure rewrite)

De-quarantine batch 3 (20 Dec 2026). This replaces the quarantined
`archive/kms/wallet.go`, whose mnemonic was deterministic (the same
first words for every wallet), whose "signing" was
`sha256(privkey||hash)` and whose export was XOR. **None of that code
is reused. Never use the archived version: anyone who has read it can
derive every wallet it made.**

## What it does

- **Mnemonic**: BIP39 English (full official 2048-word list, integrity
  hash asserted in tests), entropy from `crypto/rand`, SHA-256
  checksum validated on restore — a typo'd phrase is rejected, never
  silently derived into a different wallet.
- **Seed**: PBKDF2-HMAC-SHA512, 2048 iterations, salt
  `"mnemonic" + passphrase` (NFKD), per BIP39.
- **HD derivation**: SLIP-0010 Ed25519 (hardened only), path
  `m/44'/1313376900'/account'/0'` — **identical to `wallet-app`**, so
  the same mnemonic + passphrase + account gives the same wallet in
  both. `1313376900'` is the ZaraX chain_id used as a private,
  unregistered SLIP-44 coin type: other wallets will not derive this
  address from the mnemonic unless they implement this exact path.
- **Address**: `bech32("nusa", blake3(pubkey)[0..20])`, identical to
  `NusaTxV1::address_from_pubkey` in `src/core/nusa_tx.rs`.
- **Signing**: real Ed25519 (`crypto/ed25519`).
- **Encrypted export**: the wallet-app **v2 keyfile** format
  byte-for-byte — scrypt (N=65536, r=8, p=1) + AES-256-GCM over the
  32-byte Ed25519 seed, address/pubkey bound as GCM AAD. Keyfiles
  written here open in wallet-app and vice versa (verified both
  directions). The mnemonic is never stored in the keyfile.

Library code never prints or returns a private key/seed. The mnemonic
is returned once by `NewWallet`/`GenerateMnemonic` to the caller.

## CLI

```sh
go build -o kms ./cmd/kms

./kms create --out keyfile.json                 # 24 words, mnemonic NOT shown
./kms create --out keyfile.json --show-mnemonic # also print mnemonic once, with warning
./kms restore --out keyfile.json                # mnemonic via $KMS_MNEMONIC or prompt
./kms export  --out keyfile.json                # mnemonic -> encrypted keyfile
./kms import  --keyfile keyfile.json            # decrypt; address/pubkey only
./kms sign    --keyfile keyfile.json --message "hello"
./kms verify  --pubkey 0x… --message "hello" --signature 0x…
```

Use canonical decimal account indices `0` through `2147483647`, without
hex/octal or leading zeros. Duplicate options and positional operands are
rejected before key work. For a literal option value starting with `-`, use
`--message=VALUE` (or the corresponding option with `=`). `--force` requires
`--out`.

Secrets never come from argv: keyfile password via `$KMS_PASSWORD` /
`$NUSA_WALLET_PASSWORD` or a no-echo prompt (with confirmation when
creating), mnemonic via `$KMS_MNEMONIC` or a no-echo prompt, optional
BIP39 passphrase via `$KMS_PASSPHRASE`. Keyfiles are written `0600`
and not overwritten without `--force`. `create` refuses to make an
unrecoverable wallet (neither `--out` nor `--show-mnemonic`).

## Honest limits

- This KMS is Ed25519-only, not an ML-DSA provider. The CLI honors
  explicit local `NUSA_REQUIRE_PQ=true` by refusing all classical
  operational commands (including verification) before derivation,
  prompts or opening keyfiles; unset or `false` preserves classical
  compatibility. Invalid values fail closed. Help remains available.
  This is a CLI guard, not enforcement by the library or remote node.
  KMS cannot restore, encrypt, sign or migrate Rust hybrid v4 backups. Do not import a
  hybrid account's separate Ed component as though it were the hybrid
  identity. For explicit offline test-only ML-DSA backup preflight use
  the Node 24+ `wallet-app/nusa-wallet.mjs address --hybrid-backup FILE`
  command on the existing owner-private file; it independently derives
  both keypairs and checks address commitments without changing the
  backup. Preserve old keys until a reviewed migration and recovery
  plan exists. See [PQ migration notes](../docs/pq-migration-v4.md).

- No password/passphrase recovery. Lose the keyfile password *and*
  the mnemonic (+ passphrase, if set) and the funds are gone.
- The BIP39 passphrase is a "25th word": a wrong passphrase derives a
  different, empty wallet and nothing can detect the mistake.
- scrypt slows offline brute force of a stolen keyfile; it does not
  save a weak password. Use a strong one.
- One address per account (fixed `0'` level, matching wallet-app);
  no non-hardened derivation (SLIP-0010 Ed25519 is hardened-only), no
  multisig, no PQ/hybrid keys — those live in the Rust core/wallet-app
  v2 tx path, not here.
- English wordlist only (matching wallet-app).

## Tests

```sh
go test ./...
```

Official BIP39 vectors (entropy/mnemonic/seed), wordlist integrity,
checksum rejection, two-wallets-differ, restore-reproduces-keys with
the wallet-app address regression vector
(`abandon…about` → `nusa1twg5xnrarcpaqky5mn86ax4egvl6p2rygerakx`),
sign/verify + tamper rejection, and encrypted export/import
(correct-password-only, tamper/AAD-swap/hostile-scrypt-params
rejected). Test phrases are published BIP39 vectors — never fund them.

### Local output safety

Use an existing trusted directory on a filesystem supporting same-volume
exclusive hard-link creation. Fresh writes create an owner-only temporary
file, flush it, and commit without replacing existing destination entries.
Explicit `--force` replaces a regular destination with a fresh owner-only
file rather than truncating its existing inode; symbolic links (including
dangling links) and other non-regular outputs are refused. No external
key backup is erased automatically. Avoid concurrent forced replacement
and retain protected backups until recovery is verified.


Existing classical keyfile inputs are read without modification, but must be
bounded regular UTF-8 JSON files (64 KiB maximum). Symlink and special-file
inputs are refused; keep the original backup and use an explicitly verified
regular copy in a trusted private directory. Nonblocking/no-follow open is
used where supported; identity/size checks are not a filesystem sandbox
against a hostile local owner. This is not key migration or deletion.

Repeated JSON members, case-alias members (including escaped aliases), and
more than 64 nested containers are refused to prevent different Go/Node
interpretations. Standard v2 keyfiles are unchanged. Do not repair malformed
backups by guessing or deleting members; retain them and verify recovery
from an independently trusted backup.
