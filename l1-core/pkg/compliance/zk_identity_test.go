package compliance

import (
	"bytes"
	"testing"
)

func TestAttributeEncryptionRoundtrip(t *testing.T) {
	cl := NewComplianceLayer()
	id, err := cl.CreateIdentity("owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.SubmitKYC(id.DID, "verifier", map[string]string{"country": "ID"}); err != nil {
		t.Fatal(err)
	}
	enc := id.Attributes["country"].EncryptedValue
	if bytes.Contains(enc, []byte("ID")) && string(enc) == "encrypted_ID" {
		t.Fatal("attribute stored as labelled plaintext")
	}
	plain, err := cl.DecryptAttribute(enc)
	if err != nil || plain != "ID" {
		t.Fatalf("decrypt roundtrip failed: %q %v", plain, err)
	}
	proof, err := cl.GenerateZKProof(id.DID, "over 18")
	if err != nil {
		t.Fatal(err)
	}
	if proof.Verified {
		t.Fatal("hash commitment must not claim ZK verification")
	}
}
