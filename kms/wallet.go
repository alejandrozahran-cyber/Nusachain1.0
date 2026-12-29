package kms

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
	"github.com/zeebo/blake3"
)

// CoinType is the SLIP-0010 derivation coin type: the ZaraX chain_id.
// It is a private, UNREGISTERED SLIP-44 coin type (see doc.go).
const CoinType = 1313376900

// AddressHRP is the bech32 human-readable part of ZaraX addresses.
const AddressHRP = "nusa"

// DerivationPath returns the SLIP-0010 path for an account:
// m/44'/1313376900'/account'/0'.
func DerivationPath(account uint32) string {
	return fmt.Sprintf("m/44'/%d'/%d'/0'", CoinType, account)
}

// Wallet is an Ed25519 signing key plus its derived ZaraX address. The
// private key and seed are never exposed by any method; signing and
// encrypted export are the only operations that use them.
type Wallet struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	address    string
	account    uint32
	// fromMnemonic distinguishes HD wallets (account is meaningful)
	// from raw-seed imports (account is 0 and not a derivation claim).
	fromMnemonic bool
}

// Options controls wallet creation/restoration. The zero value is a
// 24-word mnemonic, no BIP39 passphrase, account 0.
type Options struct {
	// Words is the mnemonic length for NewWallet: 12 or 24 (0 = 24).
	Words int
	// Passphrase is the optional BIP39 "25th word" (not the keyfile
	// password). A different passphrase derives a different wallet.
	Passphrase string
	// Account is the hardened account index, in [0, 2^31).
	Account uint32
}

func (o Options) validate() error {
	if o.Account >= 1<<31 {
		return fmt.Errorf("kms: account index must be in [0, 2^31), got %d", o.Account)
	}
	return nil
}

// NewWallet creates a wallet from fresh cryptographically random
// entropy and returns it together with its mnemonic. The mnemonic is
// returned exactly once, here: the caller decides whether and how to
// show it (the kms CLI requires --show-mnemonic) and must never log or
// store it in plaintext.
func NewWallet(opts Options) (*Wallet, string, error) {
	if err := opts.validate(); err != nil {
		return nil, "", err
	}
	words := opts.Words
	if words == 0 {
		words = 24
	}
	mnemonic, err := GenerateMnemonic(words)
	if err != nil {
		return nil, "", err
	}
	wallet, err := WalletFromMnemonic(mnemonic, opts)
	if err != nil {
		return nil, "", err
	}
	return wallet, mnemonic, nil
}

// WalletFromMnemonic restores the wallet for a BIP39 mnemonic
// (checksum-validated), BIP39 passphrase and account index, deriving
// along m/44'/1313376900'/account'/0' (SLIP-0010, hardened only).
// The same inputs always reproduce the same keys and address, and
// match wallet-app's keypairFromMnemonic.
func WalletFromMnemonic(mnemonic string, opts Options) (*Wallet, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	seed, err := MnemonicToSeed(mnemonic, opts.Passphrase)
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	edSeed, err := ed25519SeedFromBIP39Seed(seed, opts.Account)
	if err != nil {
		return nil, err
	}
	defer zero(edSeed)
	wallet, err := WalletFromSeed(edSeed)
	if err != nil {
		return nil, err
	}
	wallet.account = opts.Account
	wallet.fromMnemonic = true
	return wallet, nil
}

// WalletFromSeed builds a wallet from a raw 32-byte Ed25519 seed (the
// plaintext inside an encrypted keyfile). The seed is copied; the
// caller may zero its slice afterwards.
func WalletFromSeed(seed []byte) (*Wallet, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("kms: Ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	address, err := AddressFromPubKey(publicKey)
	if err != nil {
		return nil, err
	}
	return &Wallet{privateKey: privateKey, publicKey: publicKey, address: address}, nil
}

// ed25519SeedFromBIP39Seed is SLIP-0010 Ed25519 derivation along
// m/44'/CoinType'/account'/0' from a 64-byte BIP39 seed.
func ed25519SeedFromBIP39Seed(bip39Seed []byte, account uint32) ([]byte, error) {
	if len(bip39Seed) != 64 {
		return nil, fmt.Errorf("kms: BIP39 seed must be 64 bytes, got %d", len(bip39Seed))
	}
	if account >= 1<<31 {
		return nil, fmt.Errorf("kms: account index must be in [0, 2^31), got %d", account)
	}
	hmacSHA512 := func(key, data []byte) []byte {
		mac := hmac.New(sha512.New, key)
		mac.Write(data)
		return mac.Sum(nil)
	}
	node := hmacSHA512([]byte("ed25519 seed"), bip39Seed)
	for _, index := range []uint32{44, CoinType, account, 0} {
		var indexBuf [4]byte
		binary.BigEndian.PutUint32(indexBuf[:], index+(1<<31)) // hardened
		data := make([]byte, 0, 1+32+4)
		data = append(data, 0)
		data = append(data, node[:32]...)
		data = append(data, indexBuf[:]...)
		next := hmacSHA512(node[32:], data)
		zero(node)
		node = next
	}
	seed := make([]byte, 32)
	copy(seed, node[:32])
	zero(node)
	return seed, nil
}

// Address returns the wallet's nusa1... address:
// bech32("nusa", blake3(pubkey)[0..20]).
func (w *Wallet) Address() string { return w.address }

// PublicKey returns a copy of the Ed25519 public key.
func (w *Wallet) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey{}, w.publicKey...)
}

// Account returns the derivation account index (meaningful only for
// mnemonic-derived wallets; see FromMnemonic).
func (w *Wallet) Account() uint32 { return w.account }

// FromMnemonic reports whether this wallet was derived from a mnemonic
// (true) or imported from a raw seed / keyfile (false).
func (w *Wallet) FromMnemonic() bool { return w.fromMnemonic }

// Sign returns a real Ed25519 signature over message.
func (w *Wallet) Sign(message []byte) []byte {
	return ed25519.Sign(w.privateKey, message)
}

// Verify checks an Ed25519 signature. It returns false for malformed
// or small-order keys/signature points and for tampering with a message or signature.
func Verify(publicKey ed25519.PublicKey, message, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	// crypto/ed25519 alone follows permissive verification semantics.
	// Reject small-order public keys and R using the library's point
	// decoder/cofactor operation before the ordinary signature equation.
	if !nonSmallOrderEd25519Point(publicKey) || !nonSmallOrderEd25519Point(signature[:32]) {
		return false
	}
	return ed25519.Verify(publicKey, message, signature)
}

// nonSmallOrderEd25519Point is a point-validity and small-order check,
// not a new signature implementation or full subgroup proof.
func nonSmallOrderEd25519Point(encoded []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(encoded)
	if err != nil {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}

// AddressFromPubKey derives the nusa1... address for an Ed25519 public
// key: bech32("nusa", blake3(pubkey)[0..20]), identical to
// NusaTxV1::address_from_pubkey in src/core/nusa_tx.rs.
func AddressFromPubKey(publicKey ed25519.PublicKey) (string, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return "", fmt.Errorf("kms: Ed25519 public key must be %d bytes, got %d",
			ed25519.PublicKeySize, len(publicKey))
	}
	hash := blake3.Sum256(publicKey)
	return bech32Encode(AddressHRP, hash[:20])
}

// ValidateAddress reports whether addr is a well-formed nusa1...
// address (bech32 checksum, "nusa" HRP, 20 payload bytes).
func ValidateAddress(addr string) bool {
	hrp, raw, err := bech32Decode(addr)
	return err == nil && hrp == AddressHRP && len(raw) == 20
}

var errEmptyPassword = errors.New("kms: keyfile password must be non-empty")
