package ubi

import "testing"

func TestPINStoredHashedAndPOHFailsClosed(t *testing.T) {
	h, err := hashPIN("1234")
	if err != nil || h == "1234" {
		t.Fatalf("pin not hashed: %q %v", h, err)
	}
	if !verifyPIN(h, "1234") || verifyPIN(h, "9999") {
		t.Fatal("pin verify wrong")
	}
	v := NewProofOfHumanityVerifier("", "")
	if ok, err := v.IsRegistered("0xabc"); ok || err == nil {
		t.Fatal("unconfigured POH verifier must fail closed")
	}
	if NewUBISystem().UBIPool != 0 {
		t.Fatal("model UBI pool must start empty; Rust pool is authoritative")
	}
}
