package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"filippo.io/edwards25519"
)

func TestRejectSmallOrderEd25519Points(t *testing.T) {
	identity := make(ed25519.PublicKey, 32)
	identity[0] = 1
	identityR := make([]byte, 64)
	identityR[0] = 1
	for _, message := range []string{"fixture A", "fixture B"} {
		if Ed25519Verify(identity, []byte(message), identityR) {
			t.Fatal("small-order public key and R accepted")
		}
	}
	for _, encoded := range [][]byte{identity, make([]byte, 32)} {
		if nonSmallOrderEd25519Point(encoded) {
			t.Fatal("small-order point accepted")
		}
	}
	for i := byte(0); i < 64; i++ {
		seed := sha256.Sum256([]byte{i})
		private := ed25519.NewKeyFromSeed(seed[:])
		public := private.Public().(ed25519.PublicKey)
		msg := []byte{i, i + 1}
		sig := ed25519.Sign(private, msg)
		if !Ed25519Verify(public, msg, sig) {
			t.Fatal("valid signature rejected")
		}
		copy(sig[:32], identity)
		if Ed25519Verify(public, msg, sig) {
			t.Fatal("small-order R accepted")
		}
	}
}

// Public order-8 fixture from the pinned library's extra_test.go.
// Exercise every point in its torsion subgroup, including the identity.
func TestRejectAllEightLowOrderPoints(t *testing.T) {
	encoded, err := hex.DecodeString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")
	if err != nil {
		t.Fatal(err)
	}
	generator, err := new(edwards25519.Point).SetBytes(encoded)
	if err != nil {
		t.Fatal(err)
	}
	current := edwards25519.NewIdentityPoint()
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		raw := current.Bytes()
		if seen[string(raw)] || nonSmallOrderEd25519Point(raw) {
			t.Fatal("low-order point repeated or accepted")
		}
		seen[string(raw)] = true
		current.Add(current, generator)
	}
	if current.Equal(edwards25519.NewIdentityPoint()) != 1 {
		t.Fatal("unexpected order")
	}
}
