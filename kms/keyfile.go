package kms

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

// Encrypted keyfile, format v2 — byte-for-byte the wallet-app format
// (wallet-app/lib.mjs encryptKeyfile/decryptKeyfile), so a keyfile
// written here opens in wallet-app and vice versa:
//
//	{version:2, address, pubkey,
//	 kdf:    {name:"scrypt", N, r, p, keylen, salt:<hex>},
//	 cipher: {name:"aes-256-gcm", iv:<hex>, auth_tag:<hex>,
//	          ciphertext:<hex>}}
//
// The plaintext is the raw 32-byte Ed25519 seed (never the mnemonic).
// Address and pubkey are plaintext metadata bound into the GCM
// additional authenticated data, so swapping metadata between keyfiles
// fails authentication. There is no password recovery.

const (
	// MaxEncryptedKeyfileBytes bounds the small v2 JSON envelope before parsing.
	MaxEncryptedKeyfileBytes = 64 * 1024
	keyfileVersion           = 2
	scryptN                  = 65536 // ~64 MiB, a few hundred ms
	scryptR                  = 8
	scryptP                  = 1
	scryptKeyLen             = 32
	keyfileSaltLen           = 16
	keyfileIVLen             = 12
	keyfileTagLen            = 16
	keyfileWarning           = "Encrypted ZaraX keyfile (scrypt + AES-256-GCM). " +
		"Anyone with this file AND the password controls the funds. " +
		"Never commit or share it; there is no password recovery."
)

type keyfile struct {
	Version int    `json:"version"`
	Warning string `json:"warning,omitempty"`
	Address string `json:"address"`
	Pubkey  string `json:"pubkey"`
	KDF     struct {
		Name   string `json:"name"`
		N      int    `json:"N"`
		R      int    `json:"r"`
		P      int    `json:"p"`
		Keylen int    `json:"keylen"`
		Salt   string `json:"salt"`
	} `json:"kdf"`
	Cipher struct {
		Name       string `json:"name"`
		IV         string `json:"iv"`
		AuthTag    string `json:"auth_tag"`
		Ciphertext string `json:"ciphertext"`
	} `json:"cipher"`
}

func keyfileAAD(address, pubkeyHex string) []byte {
	return []byte("nusa-keyfile-v2\n" + address + "\n" + pubkeyHex)
}

// ExportEncrypted encrypts the wallet's Ed25519 seed under password
// (scrypt + AES-256-GCM) and returns the v2 keyfile JSON. The password
// must be non-empty; choose a strong one — anyone with the file can
// brute-force it offline, scrypt only slows that down.
func (w *Wallet) ExportEncrypted(password string) ([]byte, error) {
	if password == "" {
		return nil, errEmptyPassword
	}
	salt := make([]byte, keyfileSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("kms: reading random salt: %w", err)
	}
	iv := make([]byte, keyfileIVLen)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("kms: reading random IV: %w", err)
	}
	key, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return nil, fmt.Errorf("kms: scrypt: %w", err)
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pubkeyHex := "0x" + hex.EncodeToString(w.publicKey)
	seed := w.privateKey.Seed()
	defer zero(seed)
	// Seal appends the 16-byte tag; the v2 format stores it separately.
	sealed := gcm.Seal(nil, iv, seed, keyfileAAD(w.address, pubkeyHex))
	ciphertext, tag := sealed[:len(sealed)-keyfileTagLen], sealed[len(sealed)-keyfileTagLen:]

	var kf keyfile
	kf.Version = keyfileVersion
	kf.Warning = keyfileWarning
	kf.Address = w.address
	kf.Pubkey = pubkeyHex
	kf.KDF.Name = "scrypt"
	kf.KDF.N, kf.KDF.R, kf.KDF.P, kf.KDF.Keylen = scryptN, scryptR, scryptP, scryptKeyLen
	kf.KDF.Salt = hex.EncodeToString(salt)
	kf.Cipher.Name = "aes-256-gcm"
	kf.Cipher.IV = hex.EncodeToString(iv)
	kf.Cipher.AuthTag = hex.EncodeToString(tag)
	kf.Cipher.Ciphertext = hex.EncodeToString(ciphertext)
	return json.MarshalIndent(kf, "", "  ")
}

func hexField(value, label string, expectedBytes int) ([]byte, error) {
	clean := strings.TrimPrefix(value, "0x")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != expectedBytes {
		return nil, fmt.Errorf("kms: keyfile has invalid %s (expected %d bytes hex)", label, expectedBytes)
	}
	return b, nil
}

// ASCII schema names are matched case-insensitively by Go encoding/json,
// including the Unicode simple-fold equivalents Kelvin sign and long s.
// Reject aliases within an object before typed unmarshal can merge fields.
func keyfileMemberName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r == '\u212a':
			return 'k'
		case r == '\u017f':
			return 's'
		}
		return r
	}, name)
}

func validateKeyfileMembers(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var visit func(int) error
	visit = func(depth int) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if depth >= 64 && (tok == json.Delim('{') || tok == json.Delim('[')) {
			return errors.New("keyfile JSON nesting limit exceeded")
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]struct{}{}
			for dec.More() {
				raw, err := dec.Token()
				if err != nil {
					return err
				}
				name, ok := raw.(string)
				if !ok {
					return errors.New("invalid keyfile JSON member")
				}
				folded := keyfileMemberName(name)
				if _, duplicate := seen[folded]; duplicate {
					return errors.New("duplicate or case-alias keyfile JSON member")
				}
				seen[folded] = struct{}{}
				if err = visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err = visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := visit(0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing keyfile JSON content")
	}
	return nil
}

// ImportEncrypted decrypts a v2 keyfile with password. A wrong
// password or any tampering fails AES-256-GCM authentication and is
// rejected; there is no plaintext fallback. Scrypt parameters are
// range-checked first so a hostile keyfile cannot force a huge
// allocation (same bounds as wallet-app).
func ImportEncrypted(data []byte, password string) (*Wallet, error) {
	if len(data) == 0 || len(data) > MaxEncryptedKeyfileBytes || !utf8.Valid(data) {
		return nil, errors.New("kms: keyfile input must be bounded UTF-8 JSON")
	}
	if password == "" {
		return nil, errEmptyPassword
	}
	if err := validateKeyfileMembers(data); err != nil {
		return nil, errors.New("kms: keyfile input must contain unique JSON members within the nesting limit")
	}
	var kf keyfile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("kms: keyfile is not valid JSON: %w", err)
	}
	if kf.Version != keyfileVersion {
		return nil, fmt.Errorf("kms: unsupported keyfile version %d (expected %d encrypted)", kf.Version, keyfileVersion)
	}
	if kf.KDF.Name != "scrypt" {
		return nil, fmt.Errorf("kms: unsupported keyfile kdf %q", kf.KDF.Name)
	}
	if kf.Cipher.Name != "aes-256-gcm" {
		return nil, fmt.Errorf("kms: unsupported keyfile cipher %q", kf.Cipher.Name)
	}
	n, r, p := kf.KDF.N, kf.KDF.R, kf.KDF.P
	paramsOK := n >= 1024 && n <= 1<<20 && n&(n-1) == 0 &&
		r >= 1 && r <= 32 && p >= 1 && p <= 16 &&
		kf.KDF.Keylen == 32 && n*r*p <= 1<<21
	if !paramsOK {
		return nil, errors.New("kms: keyfile has out-of-range scrypt parameters; refusing to decrypt")
	}
	salt, err := hexField(kf.KDF.Salt, "kdf.salt", keyfileSaltLen)
	if err != nil {
		return nil, err
	}
	iv, err := hexField(kf.Cipher.IV, "cipher.iv", keyfileIVLen)
	if err != nil {
		return nil, err
	}
	tag, err := hexField(kf.Cipher.AuthTag, "cipher.auth_tag", keyfileTagLen)
	if err != nil {
		return nil, err
	}
	ciphertext, err := hexField(kf.Cipher.Ciphertext, "cipher.ciphertext", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	pubkeyHex := strings.ToLower(kf.Pubkey)
	pubkey, err := hexField(pubkeyHex, "pubkey", ed25519.PublicKeySize)
	if err != nil || !strings.HasPrefix(pubkeyHex, "0x") || !ValidateAddress(kf.Address) {
		return nil, errors.New("kms: keyfile is missing a valid address/pubkey")
	}

	key, err := scrypt.Key([]byte(password), salt, n, r, p, kf.KDF.Keylen)
	if err != nil {
		return nil, fmt.Errorf("kms: scrypt: %w", err)
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := append(append([]byte{}, ciphertext...), tag...)
	seed, err := gcm.Open(nil, iv, sealed, keyfileAAD(kf.Address, pubkeyHex))
	if err != nil {
		return nil, errors.New("kms: wrong password or corrupted/tampered keyfile " +
			"(AES-256-GCM authentication failed)")
	}
	defer zero(seed)
	wallet, err := WalletFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if wallet.address != kf.Address ||
		subtle.ConstantTimeCompare(wallet.publicKey, pubkey) != 1 {
		return nil, errors.New("kms: keyfile address/pubkey do not match the decrypted key")
	}
	return wallet, nil
}
