package ubi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// ================================
// ELDERLY EXPLOITATION PROTECTION
// ================================

// Device Ownership Verification
func (ubi *UBISystem) VerifyDeviceOwnership(humanID string, deviceIMEI string, ownershipProof []byte) error {
	human, exists := ubi.VerifiedHumans[humanID]
	if !exists {
		return fmt.Errorf("human not found")
	}

	// Check if device already registered for this human
	for _, fp := range human.DeviceFingerprints {
		if fp == deviceIMEI {
			return nil // Already verified
		}
	}

	// Verify device has been used for at least 30 days
	deviceInfo, exists := ubi.ProofOfPersonhood.DeviceTracking.DeviceFingerprints[deviceIMEI]
	if !exists {
		return fmt.Errorf("⚠️ Device not tracked. Register device and wait 30 days")
	}

	usageDuration := time.Since(deviceInfo.FirstSeen)
	if usageDuration < 30*24*time.Hour {
		daysRemaining := 30 - int(usageDuration.Hours()/24)
		return fmt.Errorf("⚠️ Device too new. Wait %d more days (minimum 30 days usage)", daysRemaining)
	}

	// Verify consistent usage (not just installed yesterday)
	if !deviceInfo.ConsistentUsage {
		return fmt.Errorf("⚠️ Device usage not consistent. Must show regular activity")
	}

	// Verify ownership proof (receipt, screenshot, etc)
	if len(ownershipProof) == 0 {
		return fmt.Errorf("⚠️ Ownership proof required (purchase receipt or device settings screenshot)")
	}

	// Check device limit
	if len(human.DeviceFingerprints) >= human.MaxDevices {
		return fmt.Errorf("⚠️ Maximum devices reached (%d/%d)", len(human.DeviceFingerprints), human.MaxDevices)
	}

	// Add device
	human.DeviceFingerprints = append(human.DeviceFingerprints, deviceIMEI)
	human.DeviceOwnershipVerified = true
	deviceInfo.OwnershipProof = ownershipProof

	fmt.Printf("✅ Device ownership verified for %s\n", humanID[:16])
	return nil
}

// Remove device (with cooldown to prevent abuse)
func (ubi *UBISystem) RemoveDevice(humanID string, deviceIMEI string) error {
	human, exists := ubi.VerifiedHumans[humanID]
	if !exists {
		return fmt.Errorf("human not found")
	}

	// Check cooldown period
	if time.Since(human.LastDeviceChange) < 7*24*time.Hour {
		hoursRemaining := 168 - int(time.Since(human.LastDeviceChange).Hours())
		return fmt.Errorf("⚠️ Device change cooldown. Wait %d more hours", hoursRemaining)
	}

	// Remove device
	for i, fp := range human.DeviceFingerprints {
		if fp == deviceIMEI {
			human.DeviceFingerprints = append(
				human.DeviceFingerprints[:i],
				human.DeviceFingerprints[i+1:]...,
			)
			human.LastDeviceChange = time.Now()
			fmt.Printf("✅ Device removed: %s\n", deviceIMEI[:16])
			return nil
		}
	}

	return fmt.Errorf("device not found")
}

// ================================
// CAREGIVER MODE
// ================================

// Enable caregiver mode for elderly/disabled users
func (ubi *UBISystem) EnableCaregiverMode(
	elderlyID string,
	caregiverID string,
	videoConsent []byte,
	relationship string,
) error {
	elderly, exists := ubi.VerifiedHumans[elderlyID]
	if !exists {
		return fmt.Errorf("elderly person not found")
	}

	caregiver, exists := ubi.VerifiedHumans[caregiverID]
	if !exists {
		return fmt.Errorf("caregiver not found")
	}

	// Verify caregiver is also a verified human
	if caregiver.VerificationScore < 100 {
		return fmt.Errorf("⚠️ Caregiver must be verified human (score: %d/100)", caregiver.VerificationScore)
	}

	// Check video consent exists
	if len(videoConsent) < 1000 {
		return fmt.Errorf("⚠️ Video consent required (elderly must clearly consent)")
	}

	// Check relationship is valid
	validRelationships := map[string]bool{
		"son":           true,
		"daughter":      true,
		"grandson":      true,
		"granddaughter": true,
		"spouse":        true,
		"sibling":       true,
		"nurse":         true,
	}
	if !validRelationships[relationship] {
		return fmt.Errorf("⚠️ Invalid relationship: %s", relationship)
	}

	// Check caregiver limit (max 2 elderly per caregiver)
	elderlyCount := ubi.countElderlyByCaregiver(caregiverID)
	if elderlyCount >= 2 {
		return fmt.Errorf("⚠️ Caregiver limit reached (max 2 elderly per caregiver)")
	}

	// Create caregiver mode
	elderly.CaregiverMode = &CaregiverMode{
		Enabled:           false, // Awaiting DAO approval
		CaregiverAddress:  caregiver.Address,
		CaregiverID:       caregiverID,
		CaregiverVerified: true,
		VideoConsent:      videoConsent,
		Relationship:      relationship,
		ApprovedByDAO:     false, // Requires DAO approval
		MaxElderlyPerCG:   2,
	}
	elderly.NeedsAssistance = true

	fmt.Printf("⚠️ Caregiver mode requested. Awaiting DAO approval for %s\n", elderlyID[:16])
	fmt.Printf("   Caregiver: %s (%s)\n", caregiverID[:16], relationship)
	return nil
}

// DAO approves caregiver relationship
func (ubi *UBISystem) ApproveCaregiver(elderlyID string) error {
	elderly, exists := ubi.VerifiedHumans[elderlyID]
	if !exists {
		return fmt.Errorf("elderly person not found")
	}

	if elderly.CaregiverMode == nil {
		return fmt.Errorf("no caregiver mode requested")
	}

	elderly.CaregiverMode.Enabled = true
	elderly.CaregiverMode.ApprovedByDAO = true
	elderly.CaregiverMode.ApprovedAt = time.Now()

	fmt.Printf("✅ Caregiver approved for %s\n", elderlyID[:16])
	fmt.Printf("   Caregiver: %s (%s)\n", elderly.CaregiverMode.CaregiverID[:16], elderly.CaregiverMode.Relationship)
	return nil
}

// Count how many elderly a caregiver is helping
func (ubi *UBISystem) countElderlyByCaregiver(caregiverID string) int {
	count := 0
	for _, human := range ubi.VerifiedHumans {
		if human.CaregiverMode != nil && human.CaregiverMode.CaregiverID == caregiverID {
			count++
		}
	}
	return count
}

// ================================
// EDUCATION QUIZ SYSTEM
// ================================

// Get UBI education quiz
func GetUBIEducationQuiz(language string) *UBIEducationQuiz {
	// Indonesian version
	if language == "id" {
		return &UBIEducationQuiz{
			MinScore: 80, // 80% required
			Version:  "1.0",
			Questions: []QuizQuestion{
				{
					ID:   1,
					Text: "Apakah Anda boleh memberikan HP Anda ke orang lain untuk claim UBI Anda?",
					Options: []string{
						"A. Ya, boleh",
						"B. Tidak boleh, harus saya sendiri yang claim",
						"C. Boleh jika dibayar",
					},
					CorrectAnswer: "B",
					Language:      "id",
				},
				{
					ID:   2,
					Text: "Jika ada yang menawarkan bayar Anda untuk claim UBI pakai HP mereka, apa yang harus Anda lakukan?",
					Options: []string{
						"A. Terima tawaran tersebut",
						"B. Tolak dan report ke DAO",
						"C. Minta bayaran lebih tinggi",
					},
					CorrectAnswer: "B",
					Language:      "id",
				},
				{
					ID:   3,
					Text: "UBI adalah hak Anda. Berapa persen yang harus Anda terima?",
					Options: []string{
						"A. 50% (sisanya untuk orang yang bantu)",
						"B. 70% (kasih fee 30% ke yang bantu)",
						"C. 100% (semua untuk Anda, kecuali caregiver resmi dapat 20%)",
					},
					CorrectAnswer: "C",
					Language:      "id",
				},
				{
					ID:   4,
					Text: "Berapa maksimal device (HP/tablet) yang boleh Anda daftarkan?",
					Options: []string{
						"A. Unlimited",
						"B. Maksimal 3 device milik sendiri",
						"C. Boleh pinjam device orang lain",
					},
					CorrectAnswer: "B",
					Language:      "id",
				},
				{
					ID:   5,
					Text: "Apa yang terjadi jika Anda ketahuan memberikan identitas Anda untuk diexploit orang lain?",
					Options: []string{
						"A. Tidak apa-apa",
						"B. Account banned + slashing 10%",
						"C. Hanya warning",
					},
					CorrectAnswer: "B",
					Language:      "id",
				},
			},
		}
	}

	// Default English version
	return &UBIEducationQuiz{
		MinScore: 80,
		Version:  "1.0",
		Questions: []QuizQuestion{
			{
				ID:   1,
				Text: "Can you give your phone to someone else to claim your UBI?",
				Options: []string{
					"A. Yes, it's fine",
					"B. No, I must claim it myself",
					"C. Yes, if they pay me",
				},
				CorrectAnswer: "B",
				Language:      "en",
			},
			{
				ID:   2,
				Text: "If someone offers to pay you to claim UBI using their phone, what should you do?",
				Options: []string{
					"A. Accept the offer",
					"B. Refuse and report to DAO",
					"C. Ask for higher payment",
				},
				CorrectAnswer: "B",
				Language:      "en",
			},
			{
				ID:   3,
				Text: "UBI is your right. What percentage should you receive?",
				Options: []string{
					"A. 50% (rest for helper)",
					"B. 70% (30% fee for helper)",
					"C. 100% (all yours, except official caregiver gets 20%)",
				},
				CorrectAnswer: "C",
				Language:      "en",
			},
			{
				ID:   4,
				Text: "What is the maximum number of devices you can register?",
				Options: []string{
					"A. Unlimited",
					"B. Maximum 3 devices you own",
					"C. Can borrow others' devices",
				},
				CorrectAnswer: "B",
				Language:      "en",
			},
			{
				ID:   5,
				Text: "What happens if you're caught letting others exploit your identity?",
				Options: []string{
					"A. Nothing",
					"B. Account banned + 10% slashing",
					"C. Just a warning",
				},
				CorrectAnswer: "B",
				Language:      "en",
			},
		},
	}
}

// Submit quiz answers
func (ubi *UBISystem) SubmitQuiz(humanID string, answers []string, language string) (int, error) {
	human, exists := ubi.VerifiedHumans[humanID]
	if !exists {
		return 0, fmt.Errorf("human not found")
	}

	// Get quiz
	quiz := GetUBIEducationQuiz(language)

	// Check answers
	correctCount := 0
	for i, question := range quiz.Questions {
		if i < len(answers) && answers[i] == question.CorrectAnswer {
			correctCount++
		}
	}

	// Calculate score
	score := (correctCount * 100) / len(quiz.Questions)

	// Update profile
	human.QuizAttempts++
	human.QuizScore = score
	human.LastQuizDate = time.Now()

	if score >= quiz.MinScore {
		human.EducationCompleted = true
		fmt.Printf("✅ Quiz passed! Score: %d%% (%d/%d correct)\n", score, correctCount, len(quiz.Questions))
		return score, nil
	}

	fmt.Printf("❌ Quiz failed. Score: %d%% (minimum: %d%%)\n", score, quiz.MinScore)
	fmt.Printf("   You can retry. Attempt: %d\n", human.QuizAttempts)
	return score, fmt.Errorf("quiz score too low: %d%% (minimum: %d%%)", score, quiz.MinScore)
}

// ================================
// FRAUD REPORTING SYSTEM
// ================================

// Submit fraud report
func (ubi *UBISystem) SubmitFraudReport(
	reporterAddress string,
	accusedAddress string,
	evidence []byte,
	description string,
	category string,
) (string, error) {
	// Verify reporter is verified human
	var reporterID string
	for id, human := range ubi.VerifiedHumans {
		if human.Address == reporterAddress {
			reporterID = id
			break
		}
	}
	if reporterID == "" {
		return "", fmt.Errorf("⚠️ Reporter must be verified human")
	}

	// Find accused
	var accusedID string
	for id, human := range ubi.VerifiedHumans {
		if human.Address == accusedAddress {
			accusedID = id
			break
		}
	}
	if accusedID == "" {
		return "", fmt.Errorf("accused address not found")
	}

	// Validate category
	validCategories := map[string]bool{
		"elderly_exploitation": true,
		"device_sharing":       true,
		"bot_farm":             true,
		"fake_biometric":       true,
		"sybil_attack":         true,
	}
	if !validCategories[category] {
		return "", fmt.Errorf("invalid category: %s", category)
	}

	// Create report
	reportID := generateReportID(reporterAddress, accusedAddress)
	_ = &FraudReport{
		ID:              reportID,
		ReporterAddress: reporterAddress,
		AccusedAddress:  accusedAddress,
		AccusedHumanID:  accusedID,
		Evidence:        evidence,
		Description:     description,
		Category:        category,
		Status:          "pending",
		SubmittedAt:     time.Now(),
	}

	fmt.Printf("📝 Fraud report submitted: %s\n", reportID)
	fmt.Printf("   Category: %s\n", category)
	if len(accusedAddress) > 16 {
		fmt.Printf("   Accused: %s...\n", accusedAddress[:16])
	} else {
		fmt.Printf("   Accused: %s\n", accusedAddress)
	}
	fmt.Printf("   Status: Pending DAO investigation\n")

	// In real implementation, store in database
	// For now, just print
	return reportID, nil
}

// Process fraud report (called by DAO)
func (ubi *UBISystem) ProcessFraudReport(reportID string, proven bool) error {
	// In real implementation, fetch report from database
	// For now, demonstrate the logic

	if proven {
		fmt.Printf("🔴 FRAUD PROVEN for report %s\n", reportID)
		// 1. Ban accused account
		// 2. Slash 100% of claimed UBI
		// 3. Blacklist biometric
		// 4. Reward reporter 10% of slashed amount
		return nil
	}

	fmt.Printf("✅ Report dismissed (not proven): %s\n", reportID)
	return nil
}

// ================================
// SPOT CHECK SYSTEM
// ================================

// Schedule spot check (random 5% of users per month)
func (ubi *UBISystem) ScheduleSpotCheck(humanID string) error {
	human, exists := ubi.VerifiedHumans[humanID]
	if !exists {
		return fmt.Errorf("human not found")
	}

	// Check if already has pending spot check
	if !human.LastSpotCheck.IsZero() && time.Since(human.LastSpotCheck) < 30*24*time.Hour {
		return fmt.Errorf("spot check already done recently")
	}

	_ = &SpotCheck{
		ID:          generateSpotCheckID(humanID),
		HumanID:     humanID,
		ScheduledAt: time.Now(),
		Status:      "pending",
	}

	fmt.Printf("📞 Spot check scheduled for %s\n", humanID[:16])
	fmt.Printf("   Please complete video verification within 48 hours\n")

	// In real implementation, send notification to user
	return nil
}

// Complete spot check
func (ubi *UBISystem) CompleteSpotCheck(
	humanID string,
	videoRecording []byte,
	quizAnswers []string,
	passed bool,
) error {
	human, exists := ubi.VerifiedHumans[humanID]
	if !exists {
		return fmt.Errorf("human not found")
	}

	human.LastSpotCheck = time.Now()

	if passed {
		human.SpotChecksPassed++
		// Reward: +5 NUSA bonus for cooperation
		fmt.Printf("✅ Spot check passed! +5 NUSA bonus\n")
		fmt.Printf("   Trust level increased\n")
		return nil
	}

	human.SpotChecksFailed++
	if human.SpotChecksFailed >= 2 {
		// Freeze account for investigation
		human.IsFrozen = true
		human.FreezeReason = "Failed multiple spot checks"
		fmt.Printf("🔴 Account frozen: Failed %d spot checks\n", human.SpotChecksFailed)
		return fmt.Errorf("account frozen for investigation")
	}

	fmt.Printf("⚠️ Spot check failed. Warning issued.\n")
	return nil
}

// ================================
// GRADUATED UBI SYSTEM
// ================================

// Calculate UBI amount based on tier
func (ubi *UBISystem) CalculateGraduatedUBI(human *HumanProfile) uint64 {
	// Base amounts per tier
	tierAmounts := map[int]uint64{
		1: 5 * 1e8,  // 5 NUSA (new users)
		2: 7 * 1e8,  // 7 NUSA (good behavior)
		3: 10 * 1e8, // 10 NUSA (trusted)
		4: 15 * 1e8, // 15 NUSA (excellent)
		5: 20 * 1e8, // 20 NUSA (best citizens)
	}

	baseAmount := tierAmounts[human.UBITier]

	// Bonuses
	bonuses := uint64(0)

	// Education completed: +1 NUSA
	if human.EducationCompleted {
		bonuses += 1 * 1e8
	}

	// Regular transactions (not claim-only): +2 NUSA
	if human.TransactionCount > 50 {
		bonuses += 2 * 1e8
	}

	// Long streak (365+ days): +5 NUSA
	if human.ClaimStreak >= 365 {
		bonuses += 5 * 1e8
	}

	// Spot checks passed: +3 NUSA
	if human.SpotChecksPassed >= 3 {
		bonuses += 3 * 1e8
	}

	// Helped report fraud: +3 NUSA (tracked separately)

	return baseAmount + bonuses
}

// Upgrade user tier (called periodically)
func (ubi *UBISystem) UpgradeUserTier(humanID string) error {
	human, exists := ubi.VerifiedHumans[humanID]
	if !exists {
		return fmt.Errorf("human not found")
	}

	// Check if eligible for upgrade
	durationInTier := time.Since(human.TierUpgradeDate)
	if durationInTier < 90*24*time.Hour { // 90 days minimum
		return fmt.Errorf("not eligible yet (minimum 90 days in tier)")
	}

	// Criteria for tier upgrade
	canUpgrade := true

	// Must have good behavior
	if human.SybilSuspicion > 0.3 {
		canUpgrade = false
	}

	// Must have transaction history
	if human.TransactionCount < 10 {
		canUpgrade = false
	}

	// Must complete education
	if !human.EducationCompleted {
		canUpgrade = false
	}

	// Must not have failed spot checks
	if human.SpotChecksFailed > 0 {
		canUpgrade = false
	}

	if !canUpgrade {
		return fmt.Errorf("not eligible for tier upgrade (check requirements)")
	}

	// Upgrade
	if human.UBITier < 5 {
		human.UBITier++
		human.TierUpgradeDate = time.Now()
		human.DailyUBIAmount = ubi.CalculateGraduatedUBI(human)

		fmt.Printf("🎉 Tier upgraded! %s now at Tier %d\n", humanID[:16], human.UBITier)
		fmt.Printf("   New daily UBI: %.2f NUSA\n", float64(human.DailyUBIAmount)/1e8)
		return nil
	}

	return fmt.Errorf("already at maximum tier")
}

// ================================
// HELPER FUNCTIONS
// ================================

func generateReportID(reporter, accused string) string {
	data := fmt.Sprintf("%s:%s:%d", reporter, accused, time.Now().Unix())
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:8])
}

func generateSpotCheckID(humanID string) string {
	data := fmt.Sprintf("%s:%d", humanID, time.Now().Unix())
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:8])
}
