package crypto

import (
	"crypto/sha512"
	"testing"

	"golang.org/x/crypto/sha3"
)

func TestEd25519VerifyRejectsForgedHashSignature(t *testing.T) {
	kp, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transfer 10 NUSA")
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
	if Ed25519Verify(kp.PublicKey, []byte("transfer 10000 NUSA"), sig) {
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
