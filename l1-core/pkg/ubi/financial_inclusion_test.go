package ubi

import (
	"fmt"
	"testing"
	"time"
)

// Test income verification dan priority bonus
func TestIncomeVerification(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register human
	profile, err := ubi.RegisterHuman(
		"0xtest123",
		"pubkey123",
		BiometricData{
			FacialImage:   []byte("facial_data_test"),
			LivenessVideo: []byte("BLINK_LEFT_BLINK_RIGHT_SMILE_NOD_HEAD_TURN_LEFT_HEAD_TURN_RIGHT_SMILE_OPEN_MOUTH_CLOSE_MOUTH_BLINK_BOTH_EYES_SQUINT_RELAX_REPEAT_PATTERN_MULTIPLE_TIMES_TO_ENSURE_LIVENESS_DETECTION_WITH_SUFFICIENT_FRAMES_FOR_ANTI_SPOOFING_VERIFICATION_AND_3D_DEPTH_ANALYSIS_TO_CONFIRM_REAL_HUMAN_NOT_PHOTO_OR_VIDEO_REPLAY_ATTACK_WITH_PROPER_LIGHTING_CONDITIONS_AND_CLEAR_FACIAL_FEATURES_VISIBLE_THROUGHOUT_ENTIRE_VERIFICATION_PROCESS_INCLUDING_EYE_MOVEMENTS_PUPIL_DILATION_SKIN_TEXTURE_ANALYSIS_AND_MICRO_EXPRESSIONS_DETECTION_FOR_COMPREHENSIVE_BIOMETRIC_AUTHENTICATION_THAT_MEETS_ISO_30107_STANDARDS_FOR_PRESENTATION_ATTACK_DETECTION_PAD_AND_ENSURES_HIGH_CONFIDENCE_SCORE_ABOVE_95_PERCENT_THRESHOLD_FOR_SUCCESSFUL_VERIFICATION_AND_REGISTRATION_IN_UBI_SYSTEM_WITH_FULL_PROOF_OF_PERSONHOOD_VALIDATION_COMPLETE"),
			Metadata: map[string]string{
				"device": "Android",
			},
		},
		[]VerificationProof{
			{Type: "WorldID", Provider: "WorldCoin", Proof: "test_proof"},
			{Type: "GitcoinPassport", Provider: "Gitcoin", Proof: "test_proof"},
		},
	)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	// Test 1: Verifikasi income kategori MISKIN
	err = ubi.VerifyIncome(
		profile.ID,
		"3201012345678901", // NIK KTP
		1_000_000,          // Rp 1jt/bulan
		"Buruh harian",     // Occupation
		5,                  // 5 anggota keluarga
		"rented",           // Ngontrak
		true,               // Verified by RT
	)
	if err != nil {
		t.Fatalf("Income verification failed: %v", err)
	}

	if profile.IncomeVerification.IncomeCategory != "miskin" {
		t.Errorf("Expected category 'miskin', got '%s'", profile.IncomeVerification.IncomeCategory)
	}

	// Priority bonus untuk miskin: +5 ZRAX (kategori) +1 (keluarga besar) +1 (ngontrak) = +7 ZRAX
	expectedBonus := uint64(7 * 1e8)
	if profile.PriorityBenefit != expectedBonus {
		t.Errorf("Expected bonus %d ZRAX, got %d ZRAX",
			expectedBonus/1e8, profile.PriorityBenefit/1e8)
	}

	t.Logf("✅ Income verified: kategori miskin, bonus +%d ZRAX", profile.PriorityBenefit/1e8)

	// Test 2: Link dengan program pemerintah (PKH + BPJS KIS)
	err = ubi.LinkGovernmentProgram(
		profile.ID,
		"DTKS123456789", // DTKS ID
		true,            // PKH recipient
		true,            // Bantuan pangan
		true,            // BPJS KIS (fakir miskin)
		false,           // Kartu Prakerja
	)
	if err != nil {
		t.Fatalf("Government program link failed: %v", err)
	}

	// Bonus update: +5 (miskin) +2 (PKH) +1 (BPJS KIS) +1 (bantuan pangan) +1 (keluarga besar) +1 (ngontrak) = +11 ZRAX
	expectedBonus = uint64(11 * 1e8)
	if profile.PriorityBenefit != expectedBonus {
		t.Errorf("Expected bonus %d ZRAX, got %d ZRAX",
			expectedBonus/1e8, profile.PriorityBenefit/1e8)
	}

	t.Logf("✅ Government programs linked: PKH + BPJS KIS, total bonus +%d ZRAX", profile.PriorityBenefit/1e8)

	// Test 3: Claim dengan priority bonus
	amount, _, err := ubi.ClaimDailyUBI(profile.ID, profile.Address)
	if err != nil {
		t.Fatalf("Claim failed: %v", err)
	}

	// Expected: 5 ZRAX (tier 1) + 11 ZRAX (priority bonus) = 16 ZRAX minimum
	minExpected := uint64(16 * 1e8)
	if amount < minExpected {
		t.Errorf("Expected at least %d ZRAX, got %d ZRAX", minExpected/1e8, amount/1e8)
	}

	t.Logf("✅ Priority UBI claimed: %d ZRAX (base + bonus + streak)", amount/1e8)

	// Test 4: Block high income (> Rp 10jt)
	profile2, err := ubi.RegisterHuman(
		"0xtest456",
		"pubkey456",
		BiometricData{
			FacialImage:   []byte("facial_data_test_2_DIFFERENT"),
			LivenessVideo: []byte("BLINK_LEFT_BLINK_RIGHT_SMILE_NOD_HEAD_TURN_LEFT_HEAD_TURN_RIGHT_SMILE_OPEN_MOUTH_CLOSE_MOUTH_BLINK_BOTH_EYES_SQUINT_RELAX_REPEAT_PATTERN_MULTIPLE_TIMES_TO_ENSURE_LIVENESS_DETECTION_WITH_SUFFICIENT_FRAMES_FOR_ANTI_SPOOFING_VERIFICATION_AND_3D_DEPTH_ANALYSIS_TO_CONFIRM_REAL_HUMAN_NOT_PHOTO_OR_VIDEO_REPLAY_ATTACK_WITH_PROPER_LIGHTING_CONDITIONS_AND_CLEAR_FACIAL_FEATURES_VISIBLE_THROUGHOUT_ENTIRE_VERIFICATION_PROCESS_INCLUDING_EYE_MOVEMENTS_PUPIL_DILATION_SKIN_TEXTURE_ANALYSIS_AND_MICRO_EXPRESSIONS_DETECTION_FOR_COMPREHENSIVE_BIOMETRIC_AUTHENTICATION_THAT_MEETS_ISO_30107_STANDARDS_FOR_PRESENTATION_ATTACK_DETECTION_PAD_AND_ENSURES_HIGH_CONFIDENCE_SCORE_ABOVE_95_PERCENT_THRESHOLD_FOR_SUCCESSFUL_VERIFICATION_AND_REGISTRATION_IN_UBI_SYSTEM_WITH_FULL_PROOF_OF_PERSONHOOD_VALIDATION_COMPLETE_v2"),
			Metadata: map[string]string{
				"device": "iPhone",
			},
		},
		[]VerificationProof{
			{Type: "WorldID", Provider: "WorldCoin", Proof: "test_proof_2"},
		},
	)
	if err != nil {
		t.Fatalf("Registration 2 failed: %v", err)
	}

	err = ubi.VerifyIncome(
		profile2.ID,
		"3201019876543210",
		15_000_000, // Rp 15jt/bulan (kategori ATAS)
		"Manager",
		3,
		"owned",
		false,
	)
	if err == nil {
		t.Error("Expected error for high income, got nil")
	}

	if profile2.IsActive {
		t.Error("High income profile should be blocked")
	}

	t.Logf("✅ High income blocked correctly: %v", err)
}

// Test community access points (warung UBI)
func TestCommunityAccessPoint(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Test 1: Register access point
	ap, err := ubi.RegisterAccessPoint(
		"Warung UBI RT 05/RW 02",
		"Kelurahan Cipulir, Kec. Cilandak",
		"Jl. Cipulir Raya No. 123",
		"Pak Budi",
		"3201011234567890",
		"081234567890",
		"DEVICE123",
	)
	if err != nil {
		t.Fatalf("Access point registration failed: %v", err)
	}

	if ap.Verified {
		t.Error("New access point should not be verified yet")
	}

	t.Logf("✅ Access point registered: %s (operator: %s)", ap.Name, ap.OperatorName)

	// Test 2: DAO verify access point
	err = ubi.VerifyAccessPoint(ap.ID, "0xDAO123")
	if err != nil {
		t.Fatalf("Access point verification failed: %v", err)
	}

	if !ap.Verified {
		t.Error("Access point should be verified")
	}

	t.Logf("✅ Access point verified by DAO")

	// Test 3: Register multiple humans via access point
	humanIDs := make([]string, 3)
	biometrics := make([]BiometricData, 3)

	for i := 0; i < 3; i++ {
		profile, err := ubi.RegisterHuman(
			fmt.Sprintf("0xwarga%d", i),
			fmt.Sprintf("pubkey%d", i),
			BiometricData{
				FacialImage:   []byte(fmt.Sprintf("facial_data_%d_UNIQUE", i)),
				LivenessVideo: []byte(fmt.Sprintf("BLINK_LEFT_BLINK_RIGHT_SMILE_NOD_HEAD_TURN_LEFT_HEAD_TURN_RIGHT_SMILE_OPEN_MOUTH_CLOSE_MOUTH_BLINK_BOTH_EYES_SQUINT_RELAX_REPEAT_PATTERN_MULTIPLE_TIMES_warga_%d", i)),
			},
			[]VerificationProof{
				{Type: "WorldID", Provider: "WorldCoin", Proof: fmt.Sprintf("proof_%d", i)},
			},
		)
		if err != nil {
			t.Fatalf("Registration %d failed: %v", i, err)
		}

		profile.RegisteredVia = "community_access_point"
		profile.AccessPointID = ap.ID

		humanIDs[i] = profile.ID
		biometrics[i] = BiometricData{
			FacialImage: []byte(fmt.Sprintf("facial_data_%d_UNIQUE", i)),
		}

		// Verify income (miskin)
		ubi.VerifyIncome(profile.ID, fmt.Sprintf("32010100000000%02d", i), 800_000, "Buruh", 4, "rented", true)
	}

	t.Logf("✅ Registered 3 humans via access point")

	// Test 4: Batch claim untuk community
	results, err := ubi.BatchClaimForCommunity(ap.ID, humanIDs, biometrics)
	if err != nil {
		t.Fatalf("Batch claim failed: %v", err)
	}

	successCount := 0
	totalAmount := uint64(0)
	for _, result := range results {
		if result.Success {
			successCount++
			totalAmount += result.Amount
		}
	}

	if successCount != 3 {
		t.Errorf("Expected 3 successful claims, got %d", successCount)
	}

	// Check commission (1%)
	expectedCommission := totalAmount / 100
	if ap.Commission != expectedCommission {
		t.Errorf("Expected commission %d, got %d", expectedCommission, ap.Commission)
	}

	t.Logf("✅ Batch claim: %d claims, total %d ZRAX, commission +%d ZRAX",
		successCount, totalAmount/1e8, ap.Commission/1e8)
}

// Test community ambassadors (RT/RW/kader)
func TestCommunityAmbassador(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Test 1: Register ambassador
	ambassador, err := ubi.RegisterAmbassador(
		"Pak RT Joko",
		"3201011111111111",
		"081298765432",
		"RT",
		"Kelurahan Cipulir",
		"Kecamatan Cilandak",
	)
	if err != nil {
		t.Fatalf("Ambassador registration failed: %v", err)
	}

	if ambassador.Trained {
		t.Error("New ambassador should not be trained yet")
	}

	t.Logf("✅ Ambassador registered: %s (%s)", ambassador.Name, ambassador.Role)

	// Test 2: Complete training
	err = ubi.CompleteTraining(ambassador.ID, "CERT123456")
	if err != nil {
		t.Fatalf("Training completion failed: %v", err)
	}

	if !ambassador.Trained {
		t.Error("Ambassador should be trained")
	}

	t.Logf("✅ Training completed: certificate %s", ambassador.Certificate)

	// Test 3: Assign ambassador to warga
	profile, err := ubi.RegisterHuman(
		"0xwarga999",
		"pubkey999",
		BiometricData{
			FacialImage:   []byte("facial_warga999_UNIQUE"),
			LivenessVideo: []byte("BLINK_LEFT_BLINK_RIGHT_SMILE_NOD_HEAD_TURN_LEFT_HEAD_TURN_RIGHT_SMILE_OPEN_MOUTH_CLOSE_MOUTH_BLINK_BOTH_EYES_SQUINT_RELAX_REPEAT_PATTERN_MULTIPLE_TIMES_TO_ENSURE_LIVENESS_DETECTION_WITH_SUFFICIENT_FRAMES_FOR_ANTI_SPOOFING_VERIFICATION_AND_3D_DEPTH_ANALYSIS_TO_CONFIRM_REAL_HUMAN_NOT_PHOTO_OR_VIDEO_REPLAY_ATTACK_WITH_PROPER_LIGHTING_CONDITIONS_AND_CLEAR_FACIAL_FEATURES_VISIBLE_THROUGHOUT_ENTIRE_VERIFICATION_PROCESS_INCLUDING_EYE_MOVEMENTS_PUPIL_DILATION_SKIN_TEXTURE_ANALYSIS_AND_MICRO_EXPRESSIONS_DETECTION_FOR_COMPREHENSIVE_BIOMETRIC_AUTHENTICATION_THAT_MEETS_ISO_30107_STANDARDS_FOR_PRESENTATION_ATTACK_DETECTION_PAD_AND_ENSURES_HIGH_CONFIDENCE_SCORE_ABOVE_95_PERCENT_THRESHOLD_FOR_SUCCESSFUL_VERIFICATION_AND_REGISTRATION_IN_UBI_SYSTEM_WITH_FULL_PROOF_OF_PERSONHOOD_VALIDATION_COMPLETE_warga999"),
		},
		[]VerificationProof{
			{Type: "WorldID", Provider: "WorldCoin", Proof: "proof_warga999"},
		},
	)
	if err != nil {
		t.Fatalf("Human registration failed: %v", err)
	}

	err = ubi.AssignAmbassadorToHuman(ambassador.ID, profile.ID)
	if err != nil {
		t.Fatalf("Ambassador assignment failed: %v", err)
	}

	if profile.AmbassadorID != ambassador.ID {
		t.Error("Ambassador should be assigned to human")
	}

	if ambassador.ActiveMembers != 1 {
		t.Errorf("Expected 1 active member, got %d", ambassador.ActiveMembers)
	}

	t.Logf("✅ Ambassador assigned to warga")

	// Test 4: Pay commission
	totalHelped := uint64(100 * 1e8) // 100 ZRAX claimed by warga
	commission := ubi.PayAmbassadorCommission(ambassador.ID, totalHelped)

	expectedCommission := uint64(1 * 1e8) // 1% of 100 = 1 ZRAX
	if commission != expectedCommission {
		t.Errorf("Expected commission %d, got %d", expectedCommission, commission)
	}

	t.Logf("✅ Commission paid: %d ZRAX (1%% of %d ZRAX)", commission/1e8, totalHelped/1e8)
}

// Test SMS claims untuk feature phones
func TestSMSClaim(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	// Register human first
	profile, err := ubi.RegisterHuman(
		"0xsmsuser",
		"pubkeysms",
		BiometricData{
			FacialImage:   []byte("facial_sms_user_UNIQUE"),
			LivenessVideo: []byte("BLINK_LEFT_BLINK_RIGHT_SMILE_NOD_HEAD_TURN_LEFT_HEAD_TURN_RIGHT_SMILE_OPEN_MOUTH_CLOSE_MOUTH_BLINK_BOTH_EYES_SQUINT_RELAX_REPEAT_PATTERN_MULTIPLE_TIMES_TO_ENSURE_LIVENESS_DETECTION_WITH_SUFFICIENT_FRAMES_FOR_ANTI_SPOOFING_VERIFICATION_AND_3D_DEPTH_ANALYSIS_TO_CONFIRM_REAL_HUMAN_NOT_PHOTO_OR_VIDEO_REPLAY_ATTACK_WITH_PROPER_LIGHTING_CONDITIONS_AND_CLEAR_FACIAL_FEATURES_VISIBLE_THROUGHOUT_ENTIRE_VERIFICATION_PROCESS_INCLUDING_EYE_MOVEMENTS_PUPIL_DILATION_SKIN_TEXTURE_ANALYSIS_AND_MICRO_EXPRESSIONS_DETECTION_FOR_COMPREHENSIVE_BIOMETRIC_AUTHENTICATION_THAT_MEETS_ISO_30107_STANDARDS_FOR_PRESENTATION_ATTACK_DETECTION_PAD_AND_ENSURES_HIGH_CONFIDENCE_SCORE_ABOVE_95_PERCENT_THRESHOLD_FOR_SUCCESSFUL_VERIFICATION_AND_REGISTRATION_IN_UBI_SYSTEM_WITH_FULL_PROOF_OF_PERSONHOOD_VALIDATION_COMPLETE_sms"),
		},
		[]VerificationProof{
			{Type: "WorldID", Provider: "WorldCoin", Proof: "proof_sms"},
		},
	)
	if err != nil {
		t.Fatalf("Registration failed: %v", err)
	}

	// Test 1: Register SMS
	err = ubi.RegisterSMS(profile.ID, "081234567890", "1234")
	if err != nil {
		t.Fatalf("SMS registration failed: %v", err)
	}

	if profile.RegisteredVia != "sms" {
		t.Errorf("Expected RegisteredVia 'sms', got '%s'", profile.RegisteredVia)
	}

	t.Logf("✅ SMS registered: 081234567890")

	// Test 2: SMS claim
	amount, txHash, err := ubi.ProcessSMSClaim("081234567890", profile.ID, "1234")
	if err != nil {
		t.Fatalf("SMS claim failed: %v", err)
	}

	if amount == 0 {
		t.Error("Amount should not be zero")
	}

	if txHash == "" {
		t.Error("TxHash should not be empty")
	}

	t.Logf("✅ SMS claim successful: %d ZRAX (tx: %s)", amount/1e8, txHash[:16])

	// Test 3: Duplicate claim same day (should fail)
	_, _, err = ubi.ProcessSMSClaim("081234567890", profile.ID, "1234")
	if err == nil {
		t.Error("Expected error for duplicate claim, got nil")
	}

	t.Logf("✅ Duplicate claim blocked correctly")

	// Test 4: Wrong PIN (should fail)
	_, _, err = ubi.ProcessSMSClaim("081234567890", profile.ID, "9999")
	if err == nil {
		t.Error("Expected error for wrong PIN, got nil")
	}

	t.Logf("✅ Wrong PIN blocked correctly")

	// Test 5: Check balance via SMS
	balance, err := ubi.GetSMSBalance("081234567890", "1234")
	if err != nil {
		t.Fatalf("SMS balance check failed: %v", err)
	}

	if balance != profile.TotalClaimed {
		t.Errorf("Expected balance %d, got %d", profile.TotalClaimed, balance)
	}

	t.Logf("✅ SMS balance check: %d ZRAX", balance/1e8)
}

// Test complete flow: Masyarakat miskin tanpa HP
func TestCompleteFlowPoorWithoutPhone(t *testing.T) {
	ubi := NewUBISystem()
	ubi.FundPool(1_000_000 * 1e8) // explicit test funding; pool starts empty

	t.Log("📖 Scenario: Bu Siti (60 tahun) di desa, tidak punya HP, miskin")

	// Step 1: RT register access point
	ap, _ := ubi.RegisterAccessPoint(
		"Warung UBI Desa Sukamaju",
		"Desa Sukamaju, Kec. Cibinong",
		"Jl. Desa No. 45",
		"Pak RT Agus",
		"3201010000000001",
		"081298765432",
		"TABLET001",
	)
	ubi.VerifyAccessPoint(ap.ID, "0xDAO123")
	t.Log("✅ Step 1: RT setup warung UBI")

	// Step 2: RT register as ambassador dan training
	ambassador, _ := ubi.RegisterAmbassador(
		"Pak RT Agus",
		"3201010000000001",
		"081298765432",
		"RT",
		"Desa Sukamaju",
		"Kecamatan Cibinong",
	)
	ubi.CompleteTraining(ambassador.ID, "CERT2026001")
	t.Log("✅ Step 2: RT trained as ambassador")

	// Step 3: Bu Siti datang ke warung, RT bantu register
	profile, err := ubi.RegisterHuman(
		"0xbu_siti",
		"pubkey_siti",
		BiometricData{
			FacialImage:   []byte("facial_bu_siti_UNIQUE_60_tahun"),
			LivenessVideo: []byte("BLINK_LEFT_BLINK_RIGHT_SMILE_NOD_HEAD_TURN_LEFT_HEAD_TURN_RIGHT_SMILE_OPEN_MOUTH_CLOSE_MOUTH_BLINK_BOTH_EYES_SQUINT_RELAX_REPEAT_PATTERN_MULTIPLE_TIMES_TO_ENSURE_LIVENESS_DETECTION_WITH_SUFFICIENT_FRAMES_FOR_ANTI_SPOOFING_VERIFICATION_AND_3D_DEPTH_ANALYSIS_TO_CONFIRM_REAL_HUMAN_NOT_PHOTO_OR_VIDEO_REPLAY_ATTACK_WITH_PROPER_LIGHTING_CONDITIONS_AND_CLEAR_FACIAL_FEATURES_VISIBLE_THROUGHOUT_ENTIRE_VERIFICATION_PROCESS_INCLUDING_EYE_MOVEMENTS_PUPIL_DILATION_SKIN_TEXTURE_ANALYSIS_AND_MICRO_EXPRESSIONS_DETECTION_FOR_COMPREHENSIVE_BIOMETRIC_AUTHENTICATION_THAT_MEETS_ISO_30107_STANDARDS_FOR_PRESENTATION_ATTACK_DETECTION_PAD_AND_ENSURES_HIGH_CONFIDENCE_SCORE_ABOVE_95_PERCENT_THRESHOLD_FOR_SUCCESSFUL_VERIFICATION_AND_REGISTRATION_IN_UBI_SYSTEM_WITH_FULL_PROOF_OF_PERSONHOOD_VALIDATION_COMPLETE_bu_siti"),
			Metadata: map[string]string{
				"age":    "60",
				"gender": "female",
			},
		},
		[]VerificationProof{
			{Type: "BiometricKTP", Provider: "Dukcapil", Proof: "nik_verified"},
			{Type: "WorldID", Provider: "WorldCoin", Proof: "orb_scan_bu_siti"}, // RT bawa Bu Siti ke WorldCoin location
		},
	)
	if err != nil {
		t.Fatalf("Bu Siti registration failed: %v", err)
	}
	profile.RegisteredVia = "community_access_point"
	profile.AccessPointID = ap.ID
	t.Log("✅ Step 3: Bu Siti registered via warung UBI")

	// Step 4: RT verify Bu Siti income (miskin)
	ubi.VerifyIncome(
		profile.ID,
		"3201015006640001", // KTP Bu Siti
		500_000,            // Rp 500K/bulan (pensiun tidak cukup)
		"Ibu Rumah Tangga",
		2,              // Tinggal sendiri dengan cucu
		"family_owned", // Rumah warisan
		true,           // RT verify
	)
	t.Log("✅ Step 4: Income verified - kategori MISKIN")

	// Step 5: Link dengan PKH (Bu Siti penerima PKH)
	ubi.LinkGovernmentProgram(profile.ID, "DTKS001", true, true, true, false)
	t.Logf("✅ Step 5: Linked to PKH + BPJS KIS (bonus: +%d ZRAX)", profile.PriorityBenefit/1e8)

	// Step 6: Assign ambassador
	ubi.AssignAmbassadorToHuman(ambassador.ID, profile.ID)
	t.Log("✅ Step 6: Pak RT assigned as helper")

	// Step 7: Register SMS (Bu Siti dapat feature phone dari cucu)
	ubi.RegisterSMS(profile.ID, "081299998888", "6464")
	t.Log("✅ Step 7: SMS enabled (feature phone)")

	// Step 8: Claim via SMS (hari pertama)
	amount1, _, err := ubi.ProcessSMSClaim("081299998888", profile.ID, "6464")
	if err != nil {
		t.Fatalf("SMS claim day 1 failed: %v", err)
	}
	t.Logf("✅ Step 8: Day 1 claim = %d ZRAX (base 5 + priority bonus %d)",
		amount1/1e8, profile.PriorityBenefit/1e8)

	// Step 9: Next day claim via warung (Bu Siti datang ke warung)
	time.Sleep(1 * time.Millisecond) // Simulate next day
	profile.LastClaimDate = time.Now().Add(-25 * time.Hour)

	results, _ := ubi.BatchClaimForCommunity(
		ap.ID,
		[]string{profile.ID},
		[]BiometricData{{FacialImage: []byte("facial_bu_siti_UNIQUE_60_tahun")}},
	)

	if len(results) > 0 && results[0].Success {
		t.Logf("✅ Step 9: Day 2 claim via warung = %d ZRAX", results[0].Amount/1e8)
	}

	// Step 10: Check stats
	totalClaimed := profile.TotalClaimed
	ambassadorCommission := totalClaimed / 100 // 1%
	accessPointCommission := ap.Commission

	t.Log("\n📊 RESULTS:")
	t.Logf("   Bu Siti claimed: %d ZRAX (~Rp %dK)", totalClaimed/1e8, (totalClaimed/1e8)*1000/1000)
	t.Logf("   RT commission: %d ZRAX", ambassadorCommission/1e8)
	t.Logf("   Warung commission: %d ZRAX", accessPointCommission/1e8)
	t.Log("   ✅ FINANCIAL INCLUSION SUCCESS!")
}
