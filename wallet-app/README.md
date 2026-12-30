# ZaraX CLI wallet (phase 6: BIP39 mnemonic + encrypted keyfiles)

Minimal, working wallet for the private ZaraX dev node.
**Zero dependencies** — supported Node.js 24.24.0 LTS or a later security
patch of the 24.x line (`node:crypto` for
Ed25519; BLAKE3 and bech32 are implemented in `lib.mjs` because
Node/OpenSSL ship BLAKE2, not BLAKE3, and the chain derives addresses
with BLAKE3).

The old `wallet.dart` (Dart) wallet was removed; use this CLI instead.

## Security model

- The private key is generated/imported and used **only locally** to sign.
  It is never sent to the node. The node receives signed raw transactions
  (`nusa_sendRawTx`) and signed-request headers (pubkey + signature) only.
- The keyfile is **encrypted by default** (v2 format, mode 0600): the
  32-byte Ed25519 seed is encrypted with **AES-256-GCM** under a key
  derived with **scrypt** (`N=65536, r=8, p=1`, 16-byte random salt,
  12-byte random IV; parameters are stored in the file). Address and
  pubkey are plaintext metadata — so `address`/`balance`/`faucet`/
  `token-balance` need no password — but they are bound into the GCM
  additional authenticated data, so tampering or swapping metadata
  fails decryption. A password-free display checks metadata consistency, not
  its authenticity; verify recovery against a trusted backup before funding
  a displayed address. Signing commands (`send`, `token-create`,
  `token-transfer`, `module`) decrypt in memory only.
- Password entry: interactive **no-echo prompt** (asked twice when set),
  or env `NUSA_WALLET_PASSWORD` for automation (note: env vars are
  visible to other processes of the same user — prefer the prompt).
  The password is never logged or written anywhere. A wrong password
  fails with a clear error and a non-zero exit; there is **no password
  recovery** — lose it and the key is gone. Back up keyfile and
  password separately. New keyfiles require a password of at least
  **12 characters** (batch 26, same as the web wallet); existing
  keyfiles keep decrypting with their original shorter password.
- Legacy plaintext v1 keyfiles still load for signing, and
  `migrate` converts them to encrypted v2 (in place by default,
  verifying the address is unchanged before overwriting).
  `create`/`import --plaintext` still writes v1, with a loud warning —
  local dev only. Anyone with a plaintext file (or an encrypted file
  plus its password) controls the funds. Never commit or share
  keyfiles. The repo `.gitignore` covers the default
  `nusa-wallet-key.json` name, but keep keyfiles outside the repo
  anyway.
- Amounts are **raw integer units**, exactly as the RPC reports them
  (1 ZRAX = 10^12 base units; no display conversion is applied here).
- **Mnemonic (phase 6):** `create` generates a BIP39 English mnemonic
  (24 words default, `--words 12` for 12) and shows it **once, numbered,
  on stderr** — never in the stdout JSON and never stored in the
  keyfile. Back it up offline (paper/metal); anyone with the words
  controls the funds. Recovery is mnemonic **or** keyfile+password;
  either alone is sufficient, so protect both. `create --no-mnemonic`
  keeps the legacy random-seed flow (keyfile is then the only backup).
  `import-mnemonic` validates wordlist membership and the BIP39
  checksum before writing anything — a typo'd phrase is rejected, not
  silently turned into a different wallet. Prefer the interactive
  prompt: `--mnemonic "..."` leaks via shell history and
  `NUSA_MNEMONIC` via the process environment.
- **Derivation (stable, documented in `lib.mjs`):** BIP39 seed =
  PBKDF2-HMAC-SHA512(mnemonic, `"mnemonic"` + optional passphrase,
  2048) → SLIP-0010 Ed25519 hardened derivation along
  `m/44'/1313376900'/account'/0'` (account default 0, `--account N`).
  Coin type `1313376900'` is the ZaraX chain_id used as a private,
  **unregistered** SLIP-44 coin type — other wallets will not derive
  this address from the same mnemonic unless they implement this exact
  path. The optional BIP39 passphrase (env
  `NUSA_MNEMONIC_PASSPHRASE`, the "25th word") is **not** the keyfile
  password: a different passphrase derives a different address and the
  checksum cannot detect it. The derived 32-byte Ed25519 seed is what
  the encrypted v2 keyfile stores, exactly like a random-seed wallet.

## Setup

Nothing to install. Check Node: `node --version` (24.24.0 LTS or a later 24.x security patch).
Self-test (offline, cross-checked against the Rust `gen_nusa_tx`):

```bash
node test.mjs
```

## Usage

Node RPC defaults to `http://127.0.0.1:8545` (env `NUSA_RPC_URL`),
chain_id `1313376900` (env `NUSA_CHAIN_ID`), keyfile
`nusa-wallet-key.json` in the current directory (env `NUSA_KEYFILE`
or `--keyfile`). CLI help displays only the configured HTTP(S) origin,
not URL credentials, proxy path, query or fragment; the outbound RPC URL is
unchanged.

```bash
cd wallet-app

# 1. create a wallet — generates a 24-word BIP39 mnemonic (shown once
#    on stderr; back it up offline), prompts for a keyfile password
#    (no echo, twice). --words 12 for 12 words, --account N for another
#    account from the same mnemonic, --no-mnemonic for legacy random seed.
#    For scripts: NUSA_WALLET_PASSWORD='...' node nusa-wallet.mjs create ...
node nusa-wallet.mjs create --out /tmp/alice.json
node nusa-wallet.mjs address --keyfile /tmp/alice.json   # no password needed

# recover the same wallet from the mnemonic into a fresh keyfile
# (interactive prompt; checksum validated; same address as create):
node nusa-wallet.mjs import-mnemonic --out /tmp/alice-recovered.json
#    (or: import for a raw Ed25519 seed via a hidden prompt)

# old plaintext keyfile? encrypt it in place (address unchanged):
node nusa-wallet.mjs migrate --keyfile /tmp/old-plaintext.json

# 2. dev funds (node must run with FAUCET_ENABLED=true)
node nusa-wallet.mjs faucet --keyfile /tmp/alice.json
node nusa-wallet.mjs balance --keyfile /tmp/alice.json

# 3. send a native transfer (sequence fetched automatically, fee default 1000)
node nusa-wallet.mjs send --keyfile /tmp/alice.json \
  --to nusa1... --amount 500000 --memo "hello" --wait

# 4. module actions (phase 3 signed-request envelope, signed locally)
node nusa-wallet.mjs token-create --keyfile /tmp/alice.json \
  --name Demo --symbol DEMO --supply 5000
node nusa-wallet.mjs token-transfer --keyfile /tmp/alice.json \
  --token 0xTOKEN_DEMO --to nusa1... --amount 2000
node nusa-wallet.mjs token-balance --keyfile /tmp/alice.json --token 0xTOKEN_DEMO

# generic signed module POST for any other module endpoint:
node nusa-wallet.mjs module --keyfile /tmp/alice.json \
  --path /token/transfer \
  --body '{"token_address":"0xTOKEN_DEMO","from":"nusa1...","to":"nusa1...","amount":5}'

# lookups
node nusa-wallet.mjs tx --hash 0x...
node nusa-wallet.mjs latest
node nusa-wallet.mjs balance --address nusa1...
```

Notes:

- `token-create` always sends `creator` = your address, so the initial
  supply lands on an address that can sign (phase 3 behavior) and the
  node's actor check (signer == creator) passes. The token address the
  node assigns follows its own convention (e.g. `0xTOKEN_DEMO` for
  symbol `DEMO`); check the create response / node docs.
- Module nonces are generated as `Date.now()*1000 + random` and must be
  unique per address (the node persists them). Override with `--nonce`
  only if you know what you are doing.
- `--key <hex>` can be passed instead of `--keyfile` on any command;
  prefer keyfiles so keys do not end up in shell history.

## How it maps to the node

| Wallet | Node |
|---|---|
| address = bech32(`nusa`, BLAKE3(pubkey)[0..20]) | `NusaTxV1::address_from_pubkey` |
| `send` raw tx bytes + Ed25519 over BLAKE3(unsigned) | `sign_nusa_tx` / `encode_signed`, chain_id checked by RPC |
| module headers `x-nusa-signer/pubkey/nonce/timestamp/signature` over `nusa-signed-request:v1\nPOST\n{path}\n{sha256(body)}\n{nonce}\n{timestamp}` | `src/core/auth.rs` |
| `balance` / `faucet` / `tx` / `latest` | `nusa_getBalance` / `nusa_getSequence` / `nusa_faucet` / `nusa_getTx` / `nusa_getLatestBlock` |

`lib.mjs` is importable (`blake3`, `bech32Encode/Decode`,
`keypairFromSeed`, `generateKeypair`, `buildSignedTx`,
`signedModuleHeaders`, `encryptKeyfile`, `decryptKeyfile`,
`keypairFromKeyfile`, `keyfileIdentity`, plus BIP39:
`BIP39_WORDLIST`, `entropyToMnemonic`, `mnemonicToEntropy`,
`mnemonicToSeed`, `generateMnemonic`, `isValidMnemonic`,
`keypairFromMnemonic`, `ed25519SeedFromBip39Seed`,
`nusaDerivationPath`) if a future UI wants the same primitives.
The embedded official English wordlist is integrity-checked in
`test.mjs` (SHA-256 `2f5eed53…b24dbda`, the published
`bip-0039/english.txt` hash) together with the official BIP39 test
vectors (entropy → mnemonic → seed with passphrase `TREZOR`).
Keyfile v2 shape:

```json
{"version": 2, "address": "nusa1...", "pubkey": "0x...",
 "kdf":    {"name": "scrypt", "N": 65536, "r": 8, "p": 1, "keylen": 32,
            "salt": "<16-byte hex>"},
 "cipher": {"name": "aes-256-gcm", "iv": "<12-byte hex>",
            "auth_tag": "<16-byte hex>", "ciphertext": "<32-byte hex>"}}
```

## Known gaps

- One address per account (no address-index level, no xpub/watch-only,
  no hardware-wallet support); `--account` selects another account
  from the same mnemonic. English BIP39 wordlist only (import accepts
  12/15/18/21/24 words; generation is 12 or 24). Keyfile encryption
  protects the file at rest only — it does not protect against malware
  or a compromised machine while signing, and `migrate` overwriting in
  place is not a secure erase of the old plaintext (delete other
  plaintext copies yourself). The mnemonic is displayed on the
  terminal: anyone who can see/record the screen at create time has
  the wallet.
- **Hybrid PQ signing via external signer**: the node's new v4
  hybrid transaction and module auth use Ed25519 + FIPS 204 ML-DSA-44.
  An external signer can be configured with `--pq-scheme ml-dsa-44`,
  `--pq-pubkey` (1312-byte public key) and `--pq-sign-cmd` (receives
  hex message on stdin, returns a 2420-byte signature as hex). The command
  has a 30-second child-process timeout and bounded output (16 KiB per
  stream); failures do not echo external stdout or stderr. Classical
  wallet credentials, keyfile path and RPC API key are not passed to the
  child environment; intentional PQ signer settings remain available.
  Use only a trusted operator-configured command; this is not a process
  sandbox, and detached descendants or other environment secrets are not
  isolated by this boundary. The CLI
  does not store or generate PQ secret material; use the Rust tool.
  Legacy v2 hybrid keys/signatures and addresses need regeneration,
  never automatic conversion. Ed25519-only wallets remain unchanged.
- No fee estimation (flat default 1000 raw units, `--fee` to override).
- Token amounts go through JSON numbers in module bodies (node-side
  convention), so very large token amounts (> 2^53) are not exact there;
  native amounts are exact (BigInt → u128).

The CLI validates each command before reading a keyfile, prompting for a secret, or contacting RPC. Duplicate/unknown options, stray arguments, missing values and conflicting explicit identities are rejected. Amounts, fees, supply, account indexes and nonces use decimal integer input (explicit bare boolean flags); `create --help` prints help without generating any key. Generic signed module JSON must have unique decoded member names, and its original numeric text is preserved for signing. Generic module paths must be direct, single-leading-slash URI paths without query, fragment, dot-segment, malformed escape or URL normalization. The CLI rejects an ambiguous target before reading a signing key or probing RPC; the verified RPC origin and configured reverse-proxy prefix are preserved.

Raw Ed25519 seed import now prefers `node nusa-wallet.mjs import` with a hidden terminal prompt; the BIP39 import prompt is also hidden. Legacy `--key HEX` remains available but can expose the seed in process listings and shell history. Keep existing backups and keyfiles; this change does not delete or migrate them.


### Local hybrid v4 recovery (opt-in, pre-mainnet only)

On a **supported Node 24+ build implementing native ML-DSA-44** (verified
with Node 24.24 / OpenSSL 3.5), the CLI can consume the explicit eight-field
backup already produced by the Rust `gen_nusa_tx` v4 helper. The native
provider uses the standardized [RFC 9881 seed-only encoding](https://www.rfc-editor.org/rfc/rfc9881.html)
and pure-mode ML-DSA with empty context. This is not a validated FIPS module.

Use an owner-only **existing**, single-link file on Unix/WSL (mode 0600 or 0400, not a
symlink). Do not source it into your shell, paste the seeds into commands, or
move it onto a shared/Windows-mounted filesystem. This version's backup is
plaintext and requires offline custody; it is NOT the encrypted Ed25519
keyfile or a mnemonic. The loader validates both seeds against their public
keys and both public addresses. No key generation, overwrite, deletion, or
migration happens. Legacy Dilithium/keyfile formats are not accepted in this
mode. If the local provider is unavailable, the command fails closed rather
than falling back to Ed-only. JS native KeyObjects/strings cannot guarantee
zeroization; use only a trusted local test machine.

```sh
# Test-only existing backup, no network:
node nusa-wallet.mjs address --hybrid-backup "$HOME/private/test-hybrid.env"
# In a controlled scratch network only (chain ID checked before signing):
node nusa-wallet.mjs balance --hybrid-backup "$HOME/private/test-hybrid.env"
node nusa-wallet.mjs send --hybrid-backup "$HOME/private/test-hybrid.env" --to <test-address> --amount 1000
```

Use only that explicit option; do not combine it with any other key/PQ
configuration. Balance, native send, module requests and token commands select
the hybrid account, not its separate classical Ed25519 address. Faucet is
still dev-only. The default/classical wallet and external PQ signer remain
supported; old keys are undisturbed. No encrypted hybrid keyfile or
production migration is implemented. Consensus, browser wallets, bridge,
Ethereum signing and the entire chain are not made quantum-resistant by
this increment.

### Local keyfile output safety

Use an existing trusted directory on a filesystem that supports same-volume
exclusive hard-link creation. Fresh keyfiles are committed without replacing
any existing destination entry; temporary files are created exclusively in a
private directory and flushed before commit. Explicit `--force` or verified
in-place migration may replace a regular destination file via rename, but
output symlinks are refused. Separate migration outputs never overwrite a
file unless `--force` is given. These per-file protections are not a backup
strategy or a guarantee against an attacker controlling the directory. Keep
existing backups protected until recovery is independently verified.

### RPC response safety

The CLI rejects mismatched JSON-RPC versions/response IDs, redirects, compressed and oversized responses, and explicit unsuccessful/pending signed receipts. Responses have a 32 MiB streaming cap; reads use a 30-second timeout and signed module submissions use a 90-second timeout. An uncertain submission is not proof of failure or permission to retry: verify its committed record first. These checks trust the configured node; they do not verify independent finality.

Shared RPC JSON decoding refuses duplicate decoded member names, UTF-8 BOMs,
non-finite numbers and more than 128 nested containers. An ambiguous response
is not proof of a failed submission; reconcile the exact committed record.


Existing classical keyfile inputs are read without modification, but must be
bounded regular UTF-8 JSON files (64 KiB maximum). Symlink and special-file
inputs are refused; keep the original backup and use an explicitly verified
regular copy in a trusted private directory. Nonblocking/no-follow open is
used where supported; identity/size checks are not a filesystem sandbox
against a hostile local owner. This is not key migration or deletion.
Explicit unknown keyfile versions are never interpreted as a legacy plaintext seed. Version 1 and historical unversioned plaintext remain readable; v2 encryption is unchanged.

Repeated JSON members, case-alias members (including escaped aliases), and
more than 64 nested containers are refused to prevent different Go/Node
interpretations. Standard v2 keyfiles are unchanged. Do not repair malformed
backups by guessing or deleting members; retain them and verify recovery
from an independently trusted backup.
