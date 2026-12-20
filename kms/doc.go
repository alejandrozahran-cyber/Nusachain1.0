// Package kms is the Nusa Chain key-management / HD-wallet library: a
// secure rewrite (20 Dec 2026, de-quarantine batch 3) replacing the
// quarantined archive/kms/wallet.go, whose mnemonic was deterministic
// (the same first words for every wallet), whose "signing" was
// sha256(privkey||hash) and whose export was XOR. None of that code is
// reused here.
//
// # Derivation (identical to wallet-app/lib.mjs — changing any step
// changes every address, so treat it as consensus for this wallet)
//
//  1. Entropy from crypto/rand (128 bit = 12 words, 256 bit = 24 words;
//     import also accepts 15/18/21) + SHA-256 checksum bits -> BIP39
//     mnemonic over the official English wordlist (see wordlist.go).
//  2. BIP39 seed (64 bytes) = PBKDF2-HMAC-SHA512(mnemonic NFKD,
//     salt = "mnemonic" + passphrase NFKD, 2048 iterations). The
//     optional passphrase is the BIP39 "25th word": it is NOT the
//     keyfile password, a different passphrase derives a different
//     wallet, and the checksum cannot detect a wrong one.
//  3. SLIP-0010 Ed25519 HD derivation (hardened only, as SLIP-0010
//     requires for Ed25519): master = HMAC-SHA512(key="ed25519 seed",
//     data=BIP39 seed); each child = HMAC-SHA512(key=chain code,
//     data=0x00 || parent key || index+2^31 big-endian).
//     Path: m/44'/1313376900'/account'/0'
//     (44' = BIP44 purpose; 1313376900' = coin type = Nusa chain_id, a
//     private UNREGISTERED SLIP-44 coin type — other wallets will not
//     derive this address from the mnemonic unless they implement this
//     exact path; account' defaults to 0; 0' is the fixed
//     external/change level, one address per account).
//  4. The final 32-byte SLIP-0010 key is the Ed25519 seed. Address =
//     bech32("nusa", blake3(pubkey)[0..20]) (BIP-173 bech32, not
//     bech32m), exactly as src/core/nusa_tx.rs
//     (NusaTxV1::address_from_pubkey) and wallet-app derive it. The
//     same mnemonic therefore yields the same address in kms and in
//     wallet-app (pinned by a regression vector in wallet_test.go).
//
// # Encrypted export
//
// ExportEncrypted/ImportEncrypted use the wallet-app v2 keyfile format
// byte-for-byte: scrypt (N=65536, r=8, p=1, keylen=32, 16-byte random
// salt) + AES-256-GCM (12-byte random IV) over the raw 32-byte Ed25519
// seed, with address+pubkey bound as GCM additional authenticated data.
// A keyfile written here opens in wallet-app and vice versa. The
// mnemonic is never stored in the keyfile.
//
// # Secret handling
//
// Library code never prints, logs or returns a private key or seed.
// The mnemonic is returned exactly once, by NewWallet/GenerateMnemonic,
// to the caller that asked to create it; what the caller displays is
// the caller's decision (the kms CLI requires an explicit
// --show-mnemonic flag). There is no password recovery and no
// passphrase recovery: lose them, lose the funds.
package kms
