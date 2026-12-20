package kms

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/text/unicode/norm"
)

// bip39Wordlist is the official English wordlist split into words;
// bip39Index maps word -> 11-bit index. Built once at init from the
// verified constant in wordlist.go.
var (
	bip39Wordlist = strings.Split(bip39WordsJoined, " ")
	bip39Index    = func() map[string]int {
		m := make(map[string]int, len(bip39Wordlist))
		for i, w := range bip39Wordlist {
			m[w] = i
		}
		return m
	}()
)

// GenerateMnemonic returns a new BIP39 mnemonic from cryptographically
// random entropy (crypto/rand). wordCount must be 12 (128-bit entropy)
// or 24 (256-bit, recommended for new wallets).
//
// The returned phrase is the wallet: anyone who reads it controls the
// funds. Show it to the user once, on explicit request, and never log
// or store it in plaintext.
func GenerateMnemonic(wordCount int) (string, error) {
	var entropyBytes int
	switch wordCount {
	case 12:
		entropyBytes = 16
	case 24:
		entropyBytes = 32
	default:
		return "", fmt.Errorf("kms: GenerateMnemonic supports 12 or 24 words, got %d", wordCount)
	}
	entropy := make([]byte, entropyBytes)
	if _, err := rand.Read(entropy); err != nil {
		return "", fmt.Errorf("kms: reading random entropy: %w", err)
	}
	defer zero(entropy)
	return EntropyToMnemonic(entropy)
}

// EntropyToMnemonic encodes 16/20/24/28/32 bytes of entropy as a BIP39
// mnemonic (entropy bits + first ENT/32 bits of SHA-256(entropy),
// split into 11-bit word indices).
func EntropyToMnemonic(entropy []byte) (string, error) {
	switch len(entropy) {
	case 16, 20, 24, 28, 32:
	default:
		return "", fmt.Errorf("kms: BIP39 entropy must be 16, 20, 24, 28 or 32 bytes, got %d", len(entropy))
	}
	checksumBits := len(entropy) * 8 / 32
	hash := sha256.Sum256(entropy)

	bits := new(big.Int).SetBytes(entropy)
	bits.Lsh(bits, uint(checksumBits))
	bits.Or(bits, big.NewInt(int64(hash[0]>>(8-checksumBits))))

	wordCount := (len(entropy)*8 + checksumBits) / 11
	words := make([]string, wordCount)
	mask := big.NewInt(0x7ff)
	tmp := new(big.Int)
	for i := wordCount - 1; i >= 0; i-- {
		tmp.And(bits, mask)
		words[i] = bip39Wordlist[tmp.Int64()]
		bits.Rsh(bits, 11)
	}
	return strings.Join(words, " "), nil
}

// normalizeMnemonic applies BIP39 input normalization: NFKD, lowercase,
// any whitespace run collapsed to single spaces.
func normalizeMnemonic(mnemonic string) []string {
	normalized := strings.ToLower(norm.NFKD.String(mnemonic))
	return strings.Fields(normalized)
}

// MnemonicToEntropy validates word count, wordlist membership and the
// BIP39 checksum, and returns the recovered entropy. A typo'd phrase
// is rejected here instead of silently deriving a different wallet.
func MnemonicToEntropy(mnemonic string) ([]byte, error) {
	words := normalizeMnemonic(mnemonic)
	switch len(words) {
	case 12, 15, 18, 21, 24:
	default:
		return nil, fmt.Errorf("kms: invalid mnemonic: expected 12, 15, 18, 21 or 24 words, got %d", len(words))
	}
	bits := new(big.Int)
	for i, word := range words {
		index, ok := bip39Index[word]
		if !ok {
			return nil, fmt.Errorf("kms: invalid mnemonic: word #%d is not in the BIP39 English wordlist", i+1)
		}
		bits.Lsh(bits, 11)
		bits.Or(bits, big.NewInt(int64(index)))
	}
	checksumBits := len(words) * 11 / 33
	entropyBits := len(words)*11 - checksumBits
	givenChecksum := new(big.Int).And(bits,
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(checksumBits)), big.NewInt(1)))
	entropyValue := new(big.Int).Rsh(bits, uint(checksumBits))
	entropy := make([]byte, entropyBits/8)
	entropyValue.FillBytes(entropy)

	hash := sha256.Sum256(entropy)
	expectedChecksum := int64(hash[0] >> (8 - checksumBits))
	if givenChecksum.Int64() != expectedChecksum {
		zero(entropy)
		return nil, errors.New("kms: invalid mnemonic: checksum mismatch " +
			"(a word is wrong or out of order — check the phrase and try again)")
	}
	return entropy, nil
}

// ValidateMnemonic reports whether mnemonic is a well-formed BIP39
// phrase (word count, wordlist membership, checksum).
func ValidateMnemonic(mnemonic string) bool {
	entropy, err := MnemonicToEntropy(mnemonic)
	if err != nil {
		return false
	}
	zero(entropy)
	return true
}

// MnemonicToSeed derives the 64-byte BIP39 seed:
// PBKDF2-HMAC-SHA512(mnemonic NFKD, "mnemonic"+passphrase NFKD, 2048).
// The checksum is validated first. passphrase may be "" (the optional
// BIP39 "25th word" — not the keyfile password).
func MnemonicToSeed(mnemonic, passphrase string) ([]byte, error) {
	words := normalizeMnemonic(mnemonic)
	entropy, err := MnemonicToEntropy(mnemonic)
	if err != nil {
		return nil, err
	}
	zero(entropy)
	password := norm.NFKD.String(strings.Join(words, " "))
	salt := norm.NFKD.String("mnemonic" + passphrase)
	return pbkdf2.Key([]byte(password), []byte(salt), 2048, 64, sha512.New), nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
