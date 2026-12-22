package ubi

import (
	"testing"
)

func TestUBISystemRegistration(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	address := "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb"
	publicKey := "0x04abcd..."

	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "fake_facial_image_data"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "fake_liveness_video_data"),
	}

	verificationProofs := []VerificationProof{
		{Type: "WorldID", Provider: "WorldCoin", Proof: "0xproof123"},
		{Type: "GitcoinPassport", Provider: "Gitcoin", Proof: "0xproof456"},
	}

	profile, err := ubi.RegisterHuman(address, publicKey, biometricData, verificationProofs)

	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	if profile == nil {
		t.Fatal("Profile is nil")
	}

	if profile.Address != address {
		t.Errorf("Address mismatch: got %s, want %s", profile.Address, address)
	}

	if !profile.Verified {
		t.Error("Profile should be verified")
	}

	if profile.ReputationScore != 100 {
		t.Errorf("Initial reputation should be 100, got %d", profile.ReputationScore)
	}
}

func TestUBIDuplicateRegistration(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	address := "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb"
	publicKey := "0x04abcd..."

	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "fake_facial_image_data"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "fake_liveness_video_data"),
		Metadata:      map[string]string{"device": "test"},
	}

	verificationProofs := []VerificationProof{
		{Type: "WorldID", Provider: "WorldCoin", Proof: "0xproof123"},
		{Type: "GitcoinPassport", Provider: "Gitcoin", Proof: "0xproof456"},
	}

	_, err := ubi.RegisterHuman(address, publicKey, biometricData, verificationProofs)
	if err != nil {
		t.Fatalf("First registration failed: %v", err)
	}

	_, err = ubi.RegisterHuman(address, publicKey, biometricData, verificationProofs)
	if err == nil {
		t.Error("Duplicate registration should fail")
	}
}

func TestUBIDailyClaim(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty
	ubi.FundPool(1_000 * 1e8)

	address := "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb"
	publicKey := "0x04abcd..."

	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "fake_facial_image_data"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "fake_liveness_video_data"),
		Metadata:      map[string]string{"device": "test"},
	}

	verificationProofs := []VerificationProof{
		{Type: "WorldID", Provider: "WorldCoin", Proof: "0xproof123"},
		{Type: "GitcoinPassport", Provider: "Gitcoin", Proof: "0xproof456"},
	}

	profile, err := ubi.RegisterHuman(address, publicKey, biometricData, verificationProofs)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	amount, txHash, err := ubi.ClaimDailyUBI(profile.ID, address)
	if err != nil {
		t.Fatalf("Claim failed: %v", err)
	}

	// New users start at Tier 1 = 5 ZRAX base (graduated UBI system)
	expectedAmount := uint64(5 * 1e8) // 5 ZRAX for tier 1
	if amount < expectedAmount {
		t.Errorf("Amount mismatch: got %d, want at least %d (tier 1 base)", amount, expectedAmount)
	}

	if txHash == "" {
		t.Error("Transaction hash should not be empty")
	}

	if profile.TotalClaimed != amount {
		t.Errorf("Total claimed mismatch: got %d, want %d", profile.TotalClaimed, amount)
	}

	if profile.ClaimStreak != 1 {
		t.Errorf("Claim streak should be 1, got %d", profile.ClaimStreak)
	}
}

func TestUBIStatistics(t *testing.T) {
	ubi := NewUBISystem()

	stats := ubi.GetStatistics()

	if stats == nil {
		t.Fatal("Statistics should not be nil")
	}

	if stats["total_humans"] != 0 {
		t.Errorf("Initial total_humans should be 0, got %v", stats["total_humans"])
	}

	// Statistics returns values divided by 1e8
	poolRemaining, ok := stats["ubi_pool_remaining"].(uint64)
	if !ok {
		t.Fatal("ubi_pool_remaining type assertion failed")
	}
	if poolRemaining != 0 {
		t.Errorf("Initial pool should start empty (no invented balance), got %v", poolRemaining)
	}
}

func BenchmarkUBIClaim(b *testing.B) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty
	ubi.FundPool(1_000_000 * 1e8)

	address := "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb"
	publicKey := "0x04abcd..."

	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "fake_facial_image_data"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "fake_liveness_video_data"),
	}

	verificationProofs := []VerificationProof{
		{Type: "WorldID", Provider: "WorldCoin", Proof: "0xproof123"},
		{Type: "GitcoinPassport", Provider: "Gitcoin", Proof: "0xproof456"},
	}

	profile, _ := ubi.RegisterHuman(address, publicKey, biometricData, verificationProofs)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		profile.LastClaimDate = profile.LastClaimDate.AddDate(0, 0, -1)
		ubi.ClaimDailyUBI(profile.ID, address)
	}
}
