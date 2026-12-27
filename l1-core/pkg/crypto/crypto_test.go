package crypto

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"testing"

	"golang.org/x/crypto/sha3"
)

func TestEd25519VerifyRejectsForgedHashSignature(t *testing.T) {
	kp, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transfer 10 ZRAX")
	sig := Ed25519Sign(kp.PrivateKey, msg)
	if !Ed25519Verify(kp.PublicKey, msg, sig) {
		t.Fatal("genuine Ed25519 signature must verify")
	}
	// The old fake "QuantumVerify" accepted sha3-512(pubkey||msg)
	// as a signature — forgeable by anyone from public inputs.
	forged := sha3.Sum512(append(append([]byte{}, kp.PublicKey...), msg...))
	if Ed25519Verify(kp.PublicKey, msg, forged[:]) {
		t.Fatal("hash-of-public-inputs forgery must not verify")
	}
	// Other public-hash constructions must also fail.
	h := sha512.Sum512(append(append([]byte{}, kp.PublicKey...), msg...))
	if Ed25519Verify(kp.PublicKey, msg, h[:]) {
		t.Fatal("sha512(pubkey||msg) forgery must not verify")
	}
	// Wrong message / wrong key / truncated signature fail closed.
	if Ed25519Verify(kp.PublicKey, []byte("transfer 10000 ZRAX"), sig) {
		t.Fatal("signature must not verify for a different message")
	}
	other, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if Ed25519Verify(other.PublicKey, msg, sig) {
		t.Fatal("signature must not verify under a different key")
	}
	if Ed25519Verify(kp.PublicKey, msg, sig[:32]) {
		t.Fatal("truncated signature must not verify")
	}
	if Ed25519Verify([]byte{1, 2, 3}, msg, sig) {
		t.Fatal("malformed public key must fail closed")
	}
}

func TestKyberKEMRoundTrip(t *testing.T) {
	kp, err := GenerateKyberKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ct, ss1, err := KyberEncapsulate(kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := KyberDecapsulate(kp.PrivateKey, ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(ss1) != string(ss2) {
		t.Fatal("Kyber shared secrets must match")
	}
}

// Test-only deterministic vectors generated using CIRCL v1.3.7. These
// deliberately public seeds are never keys for real systems. This protects
// the legacy KEM encoding during a dependency upgrade, not a switch to a
// different algorithm or a claim of authenticated/PQ consensus transport.
func TestLegacyKyberEncodingSurvivesDependencyUpgrade(t *testing.T) {
	scheme := kyber512.Scheme()
	pub, priv := scheme.DeriveKeyPair(bytes.Repeat([]byte{0x42}, scheme.SeedSize()))
	pk, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	ct, ss, err := scheme.EncapsulateDeterministically(pub, bytes.Repeat([]byte{0x24}, scheme.EncapsulationSeedSize()))
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name string
		data []byte
		want string
	}{
		{"public key", pk, "332539198424b1435cf147596f6430e2b0f7eec7ef8faf04b0c01dfad3b26342"},
		{"private key encoding", sk, "f744277f0f0691655fed6973aca0e7f71b408188e90624f0ea72f31d88f5ab94"},
		{"ciphertext", ct, "0b662b585f9d72ae68799eed36eaa2be85a01b167189611ac1919c414084fe56"},
		{"shared secret", ss, "3a0546cd1a2bb38a51f25c5ba88e26d2f0ca6992c797fb8d59531e403681fc76"},
	} {
		hash := sha256.Sum256(fixture.data)
		if hex.EncodeToString(hash[:]) != fixture.want {
			t.Fatalf("legacy %s encoding differs", fixture.name)
		}
	}
	derived, err := KyberDecapsulate(sk, ct)
	if err != nil || !bytes.Equal(derived, ss) {
		t.Fatal("legacy-compatible encoded key/ciphertext failed decapsulation")
	}
}
