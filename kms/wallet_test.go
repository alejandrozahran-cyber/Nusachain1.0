package kms

import (
	"bytes"
	"strings"
	"testing"
)

// Published BIP39 test-vector phrase (all-zero entropy). Never use it
// for a real wallet; it exists here only as a derivation vector.
const testMnemonic = "abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon about"

// Restore reproduces keys/address, and matches wallet-app exactly:
// wallet-app/test.mjs pins keypairFromMnemonic(abandon..about).address
// to this value for path m/44'/1313376900'/0'/0'. If this test fails,
// kms and wallet-app have diverged and funds sent to one are not
// spendable from the other.
func TestRestoreMatchesWalletApp(t *testing.T) {
	if got := DerivationPath(0); got != "m/44'/1313376900'/0'/0'" {
		t.Fatalf("DerivationPath(0) = %q", got)
	}
	wallet, err := WalletFromMnemonic(testMnemonic, Options{})
	if err != nil {
		t.Fatal(err)
	}
	const wantAddress = "nusa1twg5xnrarcpaqky5mn86ax4egvl6p2rygerakx"
	if wallet.Address() != wantAddress {
		t.Fatalf("address = %s, want wallet-app vector %s", wallet.Address(), wantAddress)
	}
	restored, err := WalletFromMnemonic(testMnemonic, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if restored.Address() != wallet.Address() ||
		!bytes.Equal(restored.PublicKey(), wallet.PublicKey()) {
		t.Error("restore did not reproduce keys/address")
	}
	// Same signature from the restored wallet (Ed25519 is deterministic).
	msg := []byte("restore check")
	if !bytes.Equal(restored.Sign(msg), wallet.Sign(msg)) {
		t.Error("restored wallet signs differently")
	}
	// Account and passphrase each derive a different wallet.
	otherAccount, err := WalletFromMnemonic(testMnemonic, Options{Account: 1})
	if err != nil {
		t.Fatal(err)
	}
	if otherAccount.Address() == wallet.Address() {
		t.Error("account 1 derived the account 0 address")
	}
	otherPassphrase, err := WalletFromMnemonic(testMnemonic, Options{Passphrase: "TREZOR"})
	if err != nil {
		t.Fatal(err)
	}
	if otherPassphrase.Address() == wallet.Address() {
		t.Error("passphrase did not change the address")
	}
	if _, err := WalletFromMnemonic(testMnemonic, Options{Account: 1 << 31}); err == nil {
		t.Error("account 2^31 accepted, want error")
	}
}

// Sign/verify roundtrip with real Ed25519; tampering with message,
// signature or key is rejected.
func TestSignVerifyRoundtripAndTamper(t *testing.T) {
	wallet, _, err := NewWallet(Options{Words: 12})
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transfer 5 ZRAX")
	sig := wallet.Sign(msg)
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want 64", len(sig))
	}
	if !Verify(wallet.PublicKey(), msg, sig) {
		t.Fatal("valid signature rejected")
	}
	if Verify(wallet.PublicKey(), []byte("transfer 5000 ZRAX"), sig) {
		t.Error("tampered message verified")
	}
	tampered := append([]byte{}, sig...)
	tampered[0] ^= 0xff
	if Verify(wallet.PublicKey(), msg, tampered) {
		t.Error("tampered signature verified")
	}
	other, _, err := NewWallet(Options{Words: 12})
	if err != nil {
		t.Fatal(err)
	}
	if Verify(other.PublicKey(), msg, sig) {
		t.Error("signature verified under the wrong key")
	}
	if Verify(wallet.PublicKey(), msg, sig[:63]) {
		t.Error("truncated signature verified")
	}
	if Verify(nil, msg, sig) {
		t.Error("nil public key verified")
	}
}

func TestAddressValidation(t *testing.T) {
	wallet, err := WalletFromMnemonic(testMnemonic, Options{})
	if err != nil {
		t.Fatal(err)
	}
	addr := wallet.Address()
	if !strings.HasPrefix(addr, "nusa1") || !ValidateAddress(addr) {
		t.Fatalf("derived address %q invalid", addr)
	}
	// AddressFromPubKey agrees with the wallet.
	derived, err := AddressFromPubKey(wallet.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if derived != addr {
		t.Errorf("AddressFromPubKey = %s, want %s", derived, addr)
	}
	// One flipped character breaks the bech32 checksum.
	flipped := []byte(addr)
	if flipped[len(flipped)-1] == 'q' {
		flipped[len(flipped)-1] = 'p'
	} else {
		flipped[len(flipped)-1] = 'q'
	}
	if ValidateAddress(string(flipped)) {
		t.Error("checksum-tampered address accepted")
	}
	for _, bad := range []string{"", "nusa1", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
		strings.ToUpper(addr[:5]) + addr[5:]} {
		if ValidateAddress(bad) {
			t.Errorf("ValidateAddress(%q) = true, want false", bad)
		}
	}
	if _, err := AddressFromPubKey([]byte{1, 2, 3}); err == nil {
		t.Error("short public key accepted")
	}
	if _, err := WalletFromSeed([]byte{1, 2, 3}); err == nil {
		t.Error("short seed accepted")
	}
}
