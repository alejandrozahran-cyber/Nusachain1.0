package ubi

import (
	"testing"
	"time"
)

// Test Device Ownership Verification
func TestDeviceOwnershipVerification(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register human
	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "test_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "test_liveness"),
	}

	proofs := []VerificationProof{
		{Type: "WorldID", Proof: "test_sig"},
		{Type: "GitcoinPassport", Proof: "test_sig"},
	}

	profile, err := ubi.RegisterHuman("0xtest123", "pubkey123", biometricData, proofs)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	// Try to verify device ownership (should fail - device too new)
	deviceIMEI := "device123"
	ownershipProof := []byte("receipt_screenshot")

	err = ubi.VerifyDeviceOwnership(profile.ID, deviceIMEI, ownershipProof)
	if err == nil {
		t.Fatal("Should fail: device too new (need 30 days)")
	}

	// Simulate device registered 31 days ago
	ubi.ProofOfPersonhood.DeviceTracking = &DeviceTracker{
		DeviceFingerprints: make(map[string]*DeviceInfo),
		MaxDevicesPerHuman: 3,
	}

	ubi.ProofOfPersonhood.DeviceTracking.DeviceFingerprints[deviceIMEI] = &DeviceInfo{
		DeviceID:        deviceIMEI,
		FirstSeen:       time.Now().Add(-31 * 24 * time.Hour), // 31 days ago
		LastSeen:        time.Now(),
		ConsistentUsage: true,
	}

	// Now should succeed
	err = ubi.VerifyDeviceOwnership(profile.ID, deviceIMEI, ownershipProof)
	if err != nil {
		t.Fatalf("Device ownership verification failed: %v", err)
	}

	if !profile.DeviceOwnershipVerified {
		t.Fatal("DeviceOwnershipVerified should be true")
	}

	if len(profile.DeviceFingerprints) != 1 {
		t.Fatal("Should have 1 device registered")
	}

	t.Log("✅ Device ownership verification passed")
}

// Test Caregiver Mode
func TestCaregiverMode(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register elderly person
	elderlyBiometric := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "elderly_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "elderly_liveness"),
	}

	elderlyProofs := []VerificationProof{
		{Type: "WorldID", Proof: "elderly_sig"},
		{Type: "Biometric", Proof: "bio_sig"},
	}

	elderly, err := ubi.RegisterHuman("0xelderly", "pubkey_elderly", elderlyBiometric, elderlyProofs)
	if err != nil {
		t.Fatalf("Elderly registration failed: %v", err)
	}

	// Register caregiver
	caregiverBiometric := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "caregiver_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "caregiver_liveness"),
	}

	caregiverProofs := []VerificationProof{
		{Type: "WorldID", Proof: "cg_sig"},
		{Type: "GitcoinPassport", Proof: "cg_sig2"},
	}

	caregiver, err := ubi.RegisterHuman("0xcaregiver", "pubkey_cg", caregiverBiometric, caregiverProofs)
	if err != nil {
		t.Fatalf("Caregiver registration failed: %v", err)
	}

	// Enable caregiver mode
	videoConsent := make([]byte, 2000) // Video consent data
	err = ubi.EnableCaregiverMode(elderly.ID, caregiver.ID, videoConsent, "son")
	if err != nil {
		t.Fatalf("Enable caregiver mode failed: %v", err)
	}

	if elderly.CaregiverMode == nil {
		t.Fatal("CaregiverMode should not be nil")
	}

	if elderly.CaregiverMode.Enabled {
		t.Fatal("CaregiverMode should not be enabled yet (awaiting DAO approval)")
	}

	// DAO approves
	err = ubi.ApproveCaregiver(elderly.ID)
	if err != nil {
		t.Fatalf("Approve caregiver failed: %v", err)
	}

	if !elderly.CaregiverMode.Enabled {
		t.Fatal("CaregiverMode should be enabled after approval")
	}

	if !elderly.CaregiverMode.ApprovedByDAO {
		t.Fatal("ApprovedByDAO should be true")
	}

	t.Log("✅ Caregiver mode test passed")
}

// Test Education Quiz
func TestEducationQuiz(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register human
	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "test_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "test_liveness"),
	}

	proofs := []VerificationProof{
		{Type: "WorldID", Proof: "test_sig"},
		{Type: "Biometric", Proof: "bio_sig"},
	}

	profile, err := ubi.RegisterHuman("0xtest456", "pubkey456", biometricData, proofs)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	// Get quiz
	quiz := GetUBIEducationQuiz("id")
	if len(quiz.Questions) == 0 {
		t.Fatal("Quiz should have questions")
	}

	// Submit correct answers
	correctAnswers := []string{"B", "B", "C", "B", "B"}
	score, err := ubi.SubmitQuiz(profile.ID, correctAnswers, "id")
	if err != nil {
		t.Fatalf("Quiz submission failed: %v", err)
	}

	if score != 100 {
		t.Fatalf("Score should be 100%%, got %d%%", score)
	}

	if !profile.EducationCompleted {
		t.Fatal("EducationCompleted should be true")
	}

	t.Log("✅ Education quiz passed with 100% score")

	// Test wrong answers
	biometricData2 := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "test_face_DIFFERENT"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "test_liveness_DIFFERENT"),
	}
	profile2, err2 := ubi.RegisterHuman("0xtest789", "pubkey789", biometricData2, proofs)
	if err2 != nil {
		t.Fatalf("Second registration failed: %v", err2)
	}
	wrongAnswers := []string{"A", "A", "A", "A", "A"} // All wrong
	score2, err := ubi.SubmitQuiz(profile2.ID, wrongAnswers, "id")
	if err == nil {
		t.Fatal("Should fail with low score")
	}

	if score2 >= 80 {
		t.Fatalf("Score should be < 80%%, got %d%%", score2)
	}

	t.Log("✅ Failed quiz correctly detected")
}

// Test Fraud Reporting
func TestFraudReporting(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register reporter
	reporterBiometric := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "reporter_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "reporter_liveness"),
	}

	reporterProofs := []VerificationProof{
		{Type: "WorldID", Proof: "rep_sig"},
	}

	reporter, err := ubi.RegisterHuman("0xreporter", "pubkey_rep", reporterBiometric, reporterProofs)
	if err != nil {
		t.Fatalf("Reporter registration failed: %v", err)
	}

	// Register accused
	accusedBiometric := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "accused_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "accused_liveness"),
	}

	accusedProofs := []VerificationProof{
		{Type: "Biometric", Proof: "acc_sig"},
	}

	accused, err := ubi.RegisterHuman("0xaccused", "pubkey_acc", accusedBiometric, accusedProofs)
	if err != nil {
		t.Fatalf("Accused registration failed: %v", err)
	}

	// Submit fraud report
	evidence := []byte("photo_evidence_of_exploitation")
	description := "This person is exploiting 10 elderly people for UBI farming"
	category := "elderly_exploitation"

	reportID, err := ubi.SubmitFraudReport(
		reporter.Address,
		accused.Address,
		evidence,
		description,
		category,
	)
	if err != nil {
		t.Fatalf("Fraud report submission failed: %v", err)
	}

	if reportID == "" {
		t.Fatal("ReportID should not be empty")
	}

	t.Logf("✅ Fraud report submitted: %s", reportID)
}

// Test Graduated UBI
func TestGraduatedUBI(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register human
	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "test_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "test_liveness"),
	}

	proofs := []VerificationProof{
		{Type: "WorldID", Proof: "test_proof"},
		{Type: "GitcoinPassport", Proof: "test_proof"},
	}

	profile, err := ubi.RegisterHuman("0xgraduated", "pubkey_grad", biometricData, proofs)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	// Should start at Tier 1
	if profile.UBITier != 1 {
		t.Fatalf("Should start at Tier 1, got Tier %d", profile.UBITier)
	}

	// Calculate initial UBI (Tier 1 = 5 ZRAX)
	amount := ubi.CalculateGraduatedUBI(profile)
	expectedBase := uint64(5 * 1e8)
	if amount < expectedBase {
		t.Fatalf("Tier 1 should get at least 5 ZRAX, got %.2f", float64(amount)/1e8)
	}

	t.Logf("✅ Tier 1 UBI: %.2f ZRAX", float64(amount)/1e8)

	// Simulate good behavior for tier upgrade
	profile.TierUpgradeDate = time.Now().Add(-91 * 24 * time.Hour) // 91 days ago
	profile.EducationCompleted = true
	profile.TransactionCount = 50
	profile.SybilSuspicion = 0.0
	profile.SpotChecksFailed = 0

	// Try to upgrade tier
	err = ubi.UpgradeUserTier(profile.ID)
	if err != nil {
		t.Fatalf("Tier upgrade failed: %v", err)
	}

	if profile.UBITier != 2 {
		t.Fatalf("Should be upgraded to Tier 2, got Tier %d", profile.UBITier)
	}

	// Calculate new UBI (Tier 2 = 7 ZRAX)
	amount2 := ubi.CalculateGraduatedUBI(profile)
	expectedBase2 := uint64(7 * 1e8)
	if amount2 < expectedBase2 {
		t.Fatalf("Tier 2 should get at least 7 ZRAX, got %.2f", float64(amount2)/1e8)
	}

	t.Logf("✅ Tier 2 UBI: %.2f ZRAX", float64(amount2)/1e8)
	t.Log("✅ Graduated UBI system working correctly")
}

// Test Claim with Education Requirement
func TestClaimWithEducationRequirement(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register human
	biometricData := BiometricData{
		FacialImage:   []byte(string(make([]byte, 1500)) + "test_face"),
		LivenessVideo: []byte(string(make([]byte, 1500)) + "test_liveness"),
	}

	proofs := []VerificationProof{
		{Type: "WorldID", Proof: "test_proof"},
		{Type: "GitcoinPassport", Proof: "test_proof"},
	}

	profile, err := ubi.RegisterHuman("0xedutest", "pubkey_edu", biometricData, proofs)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	// Simulate having claimed 11 times (more than 10)
	profile.TotalClaimed = 11 * 1e8
	profile.EducationCompleted = false

	// Try to claim (should fail - education required)
	_, _, err = ubi.ClaimDailyUBI(profile.ID, profile.Address)
	if err == nil {
		t.Fatal("Should fail: education required after 10 claims")
	}

	t.Log("✅ Education requirement enforced correctly")

	// Complete education
	profile.EducationCompleted = true

	// Now should succeed
	_, _, err = ubi.ClaimDailyUBI(profile.ID, profile.Address)
	if err != nil {
		t.Fatalf("Claim should succeed after education: %v", err)
	}

	t.Log("✅ Claim succeeded after completing education")
}
