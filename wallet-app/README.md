# Nusa Chain CLI wallet (phase 6: BIP39 mnemonic + encrypted keyfiles)

Minimal, working wallet for the private Nusa Chain dev node.
**Zero dependencies** — Node.js ≥ 18 built-ins only (`node:crypto` for
Ed25519; BLAKE3 and bech32 are implemented in `lib.mjs` because
Node/OpenSSL ship BLAKE2, not BLAKE3, and the chain derives addresses
with BLAKE3).

The old `wallet.dart` (Dart) is left in place for reference but is
**superseded**: it did not analyze cleanly (60 issues), its `send()`
never broadcast, and `swap()` was a stub. Use this CLI instead.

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
  fails decryption. Signing commands (`send`, `token-create`,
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
  keyfiles; note the repo `.gitignore` does **not** currently cover
  the default `nusa-wallet-key.json` name, so keep keyfiles outside
  the repo or add an ignore rule.
- Amounts are **raw integer units**, exactly as the RPC reports them.
  No decimal/display conversion is applied — the chain does not define a
  display denomination yet, so the wallet does not invent one.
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
  Coin type `1313376900'` is the Nusa chain_id used as a private,
  **unregistered** SLIP-44 coin type — other wallets will not derive
  this address from the same mnemonic unless they implement this exact
  path. The optional BIP39 passphrase (env
  `NUSA_MNEMONIC_PASSPHRASE`, the "25th word") is **not** the keyfile
  password: a different passphrase derives a different address and the
  checksum cannot detect it. The derived 32-byte Ed25519 seed is what
  the encrypted v2 keyfile stores, exactly like a random-seed wallet.

## Setup

Nothing to install. Check Node: `node --version` (≥ 18).
Self-test (offline, cross-checked against the Rust `gen_nusa_tx`):

```bash
node test.mjs
```

## Usage

Node RPC defaults to `http://127.0.0.1:8545` (env `NUSA_RPC_URL`),
chain_id `1313376900` (env `NUSA_CHAIN_ID`), keyfile
`nusa-wallet-key.json` in the current directory (env `NUSA_KEYFILE`
or `--keyfile`).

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
#    (or: import --key <32-byte hex seed> for a raw Ed25519 seed)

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
- **No PQ (post-quantum) wallet signing — deliberately not faked.**
  The node does have a hybrid tx version 2 (Ed25519 + Dilithium2 via
  `pqcrypto-dilithium`, address derived from the PQ pubkey; module
  signed-requests remain Ed25519-only), but as of phase 6 no
  maintained JS/WASM library actually verifies against it. Checked
  empirically against the node's own `gen_nusa_tx` (same
  `sign_nusa_tx_pq` code path, pk/sk/sig = 1312/2560/2420 bytes):
  `@noble/post-quantum` 0.8.0 `ml_dsa44` (maintained, low-dependency)
  is FIPS 204 ML-DSA-44 — key sizes match and it can even sign with a
  Rust-generated secret key, but a Rust Dilithium2 signature **fails**
  noble verification (pre-standard Dilithium μ = H(tr‖M) vs FIPS 204
  context-framed μ), so noble signatures would likewise be rejected
  by the node's `verify_pq_signature`. `dilithium-crystals` 1.0.6
  (WASM, unmaintained ~2–3 years) is Dilithium5-only
  (2592/4864/4597 bytes — node rejects the pubkey length).
  `dilithium-crystals-js` 1.1.3 implements old round-2 parameter sets
  (no kind matches 1312/2560/2420). Current liboqs JS bindings are
  ML-DSA, i.e. the same FIPS 204 incompatibility as noble. Real PQ
  wallet support therefore needs a node-side decision first: migrate
  the node to FIPS 204 ML-DSA-44 (then noble works and this becomes a
  small wallet change), or vendor/audit a pre-standard Dilithium2
  WASM build. Hand-rolling Dilithium in JS here would be unaudited
  crypto, so it was not done. PQ accounts would also need a keyfile
  format for the PQ secret (or deterministic PQ keygen from the seed)
  and module-auth support for PQ addresses.
- No fee estimation (flat default 1000 raw units, `--fee` to override).
- Token amounts go through JSON numbers in module bodies (node-side
  convention), so very large token amounts (> 2^53) are not exact there;
  native amounts are exact (BigInt → u128).
