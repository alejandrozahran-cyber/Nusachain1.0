package kms

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// Official English wordlist integrity (bitcoin/bips english.txt):
// 2048 unique words, SHA-256 of newline-joined list + trailing newline.
func TestWordlistIntegrity(t *testing.T) {
	if len(bip39Wordlist) != 2048 {
		t.Fatalf("wordlist has %d words, want 2048", len(bip39Wordlist))
	}
	seen := make(map[string]bool, 2048)
	for _, w := range bip39Wordlist {
		if seen[w] {
			t.Fatalf("duplicate word %q", w)
		}
		seen[w] = true
	}
	if bip39Wordlist[0] != "abandon" || bip39Wordlist[2047] != "zoo" {
		t.Fatalf("wordlist endpoints %q..%q", bip39Wordlist[0], bip39Wordlist[2047])
	}
	sum := sha256.Sum256([]byte(strings.Join(bip39Wordlist, "\n") + "\n"))
	if got := hex.EncodeToString(sum[:]); got !=
		"2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Fatalf("wordlist SHA-256 = %s, not the official BIP39 English list", got)
	}
}

// Official BIP39 test vectors (trezor/python-mnemonic vectors.json,
// passphrase "TREZOR"): entropy -> mnemonic -> 64-byte seed. These are
// published vectors, never use them for a real wallet.
func TestBIP39OfficialVectors(t *testing.T) {
	vectors := []struct{ entropyHex, mnemonic, seedHex string }{
		{"00000000000000000000000000000000",
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
			"c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"},
		{"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
			"legal winner thank year wave sausage worth useful legal winner thank yellow", ""},
		{"ffffffffffffffffffffffffffffffff",
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", ""},
		{"0000000000000000000000000000000000000000000000000000000000000000",
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
			"bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"},
		{"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote", ""},
	}
	for _, v := range vectors {
		entropy, err := hex.DecodeString(v.entropyHex)
		if err != nil {
			t.Fatal(err)
		}
		mnemonic, err := EntropyToMnemonic(entropy)
		if err != nil {
			t.Fatal(err)
		}
		if mnemonic != v.mnemonic {
			t.Errorf("entropy %s: mnemonic %q, want %q", v.entropyHex, mnemonic, v.mnemonic)
		}
		recovered, err := MnemonicToEntropy(v.mnemonic)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(recovered) != v.entropyHex {
			t.Errorf("mnemonic %q: entropy %x, want %s", v.mnemonic, recovered, v.entropyHex)
		}
		if !ValidateMnemonic(v.mnemonic) {
			t.Errorf("ValidateMnemonic(%q) = false", v.mnemonic)
		}
		if v.seedHex != "" {
			seed, err := MnemonicToSeed(v.mnemonic, "TREZOR")
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(seed) != v.seedHex {
				t.Errorf("seed = %x, want %s", seed, v.seedHex)
			}
		}
	}
}

func TestMnemonicNormalizationAndRejection(t *testing.T) {
	// Case/extra whitespace do not change the phrase.
	if !ValidateMnemonic("  Abandon   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT ") {
		t.Error("normalization: valid phrase rejected")
	}
	// Invalid checksum / unknown word / wrong count are all rejected.
	invalid := []string{
		strings.Repeat("abandon ", 11) + "abandon", // checksum mismatch
		strings.Repeat("zoo ", 11) + "zoo",         // checksum mismatch
		strings.Repeat("abandon ", 11) + "notaword",
		"abandon abandon abandon",
		"",
	}
	for _, phrase := range invalid {
		if ValidateMnemonic(phrase) {
			t.Errorf("ValidateMnemonic(%q) = true, want false", phrase)
		}
		if _, err := MnemonicToSeed(phrase, ""); err == nil {
			t.Errorf("MnemonicToSeed(%q) succeeded, want error", phrase)
		}
		if _, err := WalletFromMnemonic(phrase, Options{}); err == nil {
			t.Errorf("WalletFromMnemonic(%q) succeeded, want error", phrase)
		}
	}
}

// Generation: 12/24 words, always checksum-valid, round-trips entropy,
// and two generated wallets differ (the quarantined code always
// produced the same phrase).
func TestGenerateMnemonic(t *testing.T) {
	for _, count := range []int{12, 24} {
		generated, err := GenerateMnemonic(count)
		if err != nil {
			t.Fatal(err)
		}
		if len(strings.Fields(generated)) != count {
			t.Errorf("GenerateMnemonic(%d) = %d words", count, len(strings.Fields(generated)))
		}
		if !ValidateMnemonic(generated) {
			t.Errorf("generated %d-word mnemonic fails checksum", count)
		}
		entropy, err := MnemonicToEntropy(generated)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip, err := EntropyToMnemonic(entropy)
		if err != nil {
			t.Fatal(err)
		}
		if roundTrip != generated {
			t.Error("entropy round-trip changed the mnemonic")
		}
	}
	if _, err := GenerateMnemonic(13); err == nil {
		t.Error("GenerateMnemonic(13) succeeded, want error")
	}

	first, firstMnemonic, err := NewWallet(Options{})
	if err != nil {
		t.Fatal(err)
	}
	second, secondMnemonic, err := NewWallet(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if firstMnemonic == secondMnemonic {
		t.Error("two generated mnemonics are identical")
	}
	if first.Address() == second.Address() {
		t.Error("two generated wallets have the same address")
	}
	if !ValidateAddress(first.Address()) || !ValidateAddress(second.Address()) {
		t.Error("generated address fails ValidateAddress")
	}
}
