package ubi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

// PINs are stored only as scrypt hashes with a per-record random salt.
func hashPIN(pin string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := scrypt.Key([]byte(pin), salt, 32768, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(key), nil
}

func verifyPIN(stored, pin string) bool {
	parts := strings.Split(stored, ":")
	if len(parts) != 2 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[0])
	want, err2 := hex.DecodeString(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := scrypt.Key([]byte(pin), salt, 32768, 8, 1, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ============================================================================
// INCOME VERIFICATION - Target Masyarakat Miskin
// ============================================================================

// VerifyIncome - Verifikasi income dan kategori kemiskinan
func (ubi *UBISystem) VerifyIncome(
	humanID string,
	nik string,
	monthlyIncome uint64,
	occupation string,
	familyMembers int,
	houseOwnership string,
	verifiedByRT bool,
) error {
	profile, exists := ubi.Humans[humanID]
	if !exists {
		return errors.New("human not registered")
	}

	// Determine income category
	category := "menengah"
	if monthlyIncome < 1500000 { // < Rp 1.5jt
		category = "miskin"
	} else if monthlyIncome < 2500000 { // < Rp 2.5jt
		category = "rentan_miskin"
	} else if monthlyIncome < 5000000 { // < Rp 5jt
		category = "menengah_bawah"
	} else if monthlyIncome < 10000000 { // < Rp 10jt
		category = "menengah"
	} else {
		category = "atas"
	}

	// Block high-income people from UBI
	if category == "atas" {
		profile.IsActive = false
		profile.FreezeReason = "Income too high - UBI untuk masyarakat miskin"
		fmt.Printf("❌ UBI diblokir: Income > Rp 10jt (kategori: %s)\n", category)
		return errors.New("income too high - UBI untuk masyarakat miskin")
	}

	profile.IncomeVerification = &IncomeVerification{
		NIK:              nik,
		MonthlyIncome:    monthlyIncome,
		Occupation:       occupation,
		FamilyMembers:    familyMembers,
		HouseOwnership:   houseOwnership,
		IncomeCategory:   category,
		VerifiedByRT:     verifiedByRT,
		VerificationDate: time.Now(),
		UpdatedAt:        time.Now(),
	}

	// Calculate priority benefit (bonus untuk yang miskin)
	profile.PriorityBenefit = ubi.CalculatePriorityBonus(profile)

	addressDisplay := profile.Address
	if len(addressDisplay) > 16 {
		addressDisplay = addressDisplay[:16]
	}

	fmt.Printf("✅ Income verified: %s (kategori: %s, bonus: +%d ZRAX/hari)\n",
		addressDisplay, category, profile.PriorityBenefit/1e8)

	return nil
}

// LinkGovernmentProgram - Link dengan program pemerintah (PKH, DTKS, BPJS KIS)
func (ubi *UBISystem) LinkGovernmentProgram(
	humanID string,
	dtksID string,
	pkhRecipient bool,
	bantuanPangan bool,
	bpjsKIS bool,
	kartuPrakerja bool,
) error {
	profile, exists := ubi.Humans[humanID]
	if !exists {
		return errors.New("human not registered")
	}

	if profile.IncomeVerification == nil {
		return errors.New("income verification required first")
	}

	profile.IncomeVerification.DTKS_ID = dtksID
	profile.IncomeVerification.PKH_Recipient = pkhRecipient
	profile.IncomeVerification.BantuanPangan = bantuanPangan
	profile.IncomeVerification.BPJS_KIS = bpjsKIS
	profile.IncomeVerification.KartuPrakerja = kartuPrakerja
	profile.IncomeVerification.UpdatedAt = time.Now()

	// Recalculate priority benefit
	profile.PriorityBenefit = ubi.CalculatePriorityBonus(profile)

	fmt.Printf("✅ Government programs linked: PKH=%v, BPJS_KIS=%v (bonus: +%d ZRAX)\n",
		pkhRecipient, bpjsKIS, profile.PriorityBenefit/1e8)

	return nil
}

// CalculatePriorityBonus - Hitung bonus untuk masyarakat miskin
func (ubi *UBISystem) CalculatePriorityBonus(profile *HumanProfile) uint64 {
	if profile.IncomeVerification == nil {
		return 0
	}

	bonus := uint64(0)
	income := profile.IncomeVerification

	// Bonus berdasarkan kategori
	switch income.IncomeCategory {
	case "miskin":
		bonus += 5 * 1e8 // +5 ZRAX
	case "rentan_miskin":
		bonus += 3 * 1e8 // +3 ZRAX
	case "menengah_bawah":
		bonus += 1 * 1e8 // +1 ZRAX
	}

	// Bonus program pemerintah
	if income.PKH_Recipient {
		bonus += 2 * 1e8 // +2 ZRAX (penerima PKH)
	}
	if income.BPJS_KIS {
		bonus += 1 * 1e8 // +1 ZRAX (fakir miskin)
	}
	if income.BantuanPangan {
		bonus += 1 * 1e8 // +1 ZRAX
	}

	// Bonus keluarga besar
	if income.FamilyMembers >= 5 {
		bonus += 1 * 1e8 // +1 ZRAX (tanggungan banyak)
	}

	// Bonus tidak punya rumah
	if income.HouseOwnership == "rented" || income.HouseOwnership == "homeless" {
		bonus += 1 * 1e8 // +1 ZRAX
	}

	return bonus
}

// ============================================================================
// COMMUNITY ACCESS POINTS - Untuk yang tidak punya HP
// ============================================================================

// RegisterAccessPoint - Daftar warung UBI / RT office
func (ubi *UBISystem) RegisterAccessPoint(
	name string,
	location string,
	address string,
	operatorName string,
	operatorNIK string,
	operatorPhone string,
	deviceID string,
) (*CommunityAccessPoint, error) {
	// Generate ID
	hash := sha256.Sum256([]byte(operatorNIK + deviceID + location))
	id := hex.EncodeToString(hash[:])[:16]

	// Check if already registered
	for _, ap := range ubi.AccessPoints {
		if ap.OperatorNIK == operatorNIK {
			return nil, errors.New("operator already registered")
		}
	}

	accessPoint := &CommunityAccessPoint{
		ID:            id,
		Name:          name,
		Location:      location,
		Address:       address,
		OperatorName:  operatorName,
		OperatorNIK:   operatorNIK,
		OperatorPhone: operatorPhone,
		DeviceID:      deviceID,
		Verified:      false, // Needs DAO verification
		DailyLimit:    50,    // Max 50 orang/hari
		ActiveHumans:  0,
		TotalClaimed:  0,
		Commission:    0,
		Rating:        5.0,
		CreatedAt:     time.Now(),
		LastActive:    time.Now(),
	}

	ubi.AccessPoints[id] = accessPoint

	fmt.Printf("📍 Access Point registered: %s at %s (operator: %s)\n",
		name, location, operatorName)
	fmt.Printf("⏳ Waiting for DAO verification...\n")

	return accessPoint, nil
}

// VerifyAccessPoint - DAO verify access point adalah lokasi asli
func (ubi *UBISystem) VerifyAccessPoint(
	accessPointID string,
	verifierAddress string,
) error {
	ap, exists := ubi.AccessPoints[accessPointID]
	if !exists {
		return errors.New("access point not found")
	}

	ap.Verified = true
	ap.VerifiedBy = verifierAddress

	verifierDisplay := verifierAddress
	if len(verifierDisplay) > 16 {
		verifierDisplay = verifierDisplay[:16]
	}

	fmt.Printf("✅ Access Point verified: %s (by %s)\n",
		ap.Name, verifierDisplay)

	return nil
}

// BatchClaimForCommunity - Operator claim untuk multiple orang (batch)
func (ubi *UBISystem) BatchClaimForCommunity(
	accessPointID string,
	humanIDs []string,
	biometricProofs []BiometricData,
) ([]ClaimResult, error) {
	ap, exists := ubi.AccessPoints[accessPointID]
	if !exists {
		return nil, errors.New("access point not found")
	}

	if !ap.Verified {
		return nil, errors.New("access point not verified by DAO")
	}

	if len(humanIDs) > ap.DailyLimit {
		return nil, fmt.Errorf("daily limit exceeded: max %d claims/hari", ap.DailyLimit)
	}

	results := make([]ClaimResult, 0)
	totalClaimed := uint64(0)

	for i, humanID := range humanIDs {
		// Verify biometric
		if i < len(biometricProofs) && len(biometricProofs[i].FacialImage) > 0 {
			// Verify against the facial hash recorded at registration.
			prof, exists := ubi.Humans[humanID]
			want := ""
			if exists {
				want = prof.BiometricHash
				if want == "" {
					want = prof.FacialHash
				}
			}
			got := hashBiometric(biometricProofs[i].FacialImage)
			if !exists || want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				results = append(results, ClaimResult{
					HumanID: humanID,
					Success: false,
					Error:   "biometric proof does not match registered profile",
				})
				continue
			}
		}

		// Claim UBI
		profile, exists := ubi.Humans[humanID]
		if !exists {
			results = append(results, ClaimResult{
				HumanID: humanID,
				Success: false,
				Error:   "human not registered",
			})
			continue
		}

		amount, txHash, err := ubi.ClaimDailyUBI(humanID, profile.Address)
		if err != nil {
			results = append(results, ClaimResult{
				HumanID: humanID,
				Success: false,
				Error:   err.Error(),
			})
			continue
		}

		totalClaimed += amount
		results = append(results, ClaimResult{
			HumanID: humanID,
			Success: true,
			Amount:  amount,
			TxHash:  txHash,
		})
	}

	// Update access point stats
	ap.TotalClaimed += totalClaimed
	ap.Commission += totalClaimed / 100 // 1% commission
	ap.LastActive = time.Now()

	fmt.Printf("✅ Batch claim completed: %d claims, total %d ZRAX (commission: +%d ZRAX)\n",
		len(results), totalClaimed/1e8, (totalClaimed/100)/1e8)

	return results, nil
}

type ClaimResult struct {
	HumanID string
	Success bool
	Amount  uint64
	TxHash  string
	Error   string
}

// ============================================================================
// COMMUNITY AMBASSADORS - RT/RW/Kader yang trained
// ============================================================================

// RegisterAmbassador - Daftar RT/RW/kader sebagai ambassador
func (ubi *UBISystem) RegisterAmbassador(
	name string,
	nik string,
	phone string,
	role string,
	village string,
	kecamatan string,
) (*CommunityAmbassador, error) {
	// Generate ID
	hash := sha256.Sum256([]byte(nik + phone))
	id := hex.EncodeToString(hash[:])[:16]

	// Check if already registered
	for _, ambassador := range ubi.Ambassadors {
		if ambassador.NIK == nik {
			return nil, errors.New("ambassador already registered")
		}
	}

	ambassador := &CommunityAmbassador{
		ID:              id,
		Name:            name,
		NIK:             nik,
		Phone:           phone,
		Role:            role,
		Village:         village,
		Kecamatan:       kecamatan,
		Trained:         false, // Needs training
		ActiveMembers:   0,
		TotalCommission: 0,
		Rating:          5.0,
		CreatedAt:       time.Now(),
		LastActive:      time.Now(),
	}

	ubi.Ambassadors[id] = ambassador

	fmt.Printf("👤 Ambassador registered: %s (%s) at %s\n", name, role, village)
	fmt.Printf("📚 Next step: Attend training workshop\n")

	return ambassador, nil
}

// CompleteTraining - Ambassador selesai training
func (ubi *UBISystem) CompleteTraining(ambassadorID string, certificateID string) error {
	ambassador, exists := ubi.Ambassadors[ambassadorID]
	if !exists {
		return errors.New("ambassador not found")
	}

	ambassador.Trained = true
	ambassador.TrainingDate = time.Now()
	ambassador.Certificate = certificateID

	fmt.Printf("🎓 Training completed: %s (certificate: %s)\n",
		ambassador.Name, certificateID)

	return nil
}

// AssignAmbassadorToHuman - Link ambassador dengan warga yang dibantu
func (ubi *UBISystem) AssignAmbassadorToHuman(
	ambassadorID string,
	humanID string,
) error {
	ambassador, exists := ubi.Ambassadors[ambassadorID]
	if !exists {
		return errors.New("ambassador not found")
	}

	if !ambassador.Trained {
		return errors.New("ambassador must complete training first")
	}

	profile, exists := ubi.Humans[humanID]
	if !exists {
		return errors.New("human not registered")
	}

	profile.AmbassadorID = ambassadorID
	ambassador.ActiveMembers++
	ambassador.LastActive = time.Now()

	addressDisplay := profile.Address
	if len(addressDisplay) > 16 {
		addressDisplay = addressDisplay[:16]
	}

	fmt.Printf("✅ Ambassador assigned: %s bantu %s\n",
		ambassador.Name, addressDisplay)

	return nil
}

// PayAmbassadorCommission - Bayar commission untuk ambassador
func (ubi *UBISystem) PayAmbassadorCommission(
	ambassadorID string,
	totalHelped uint64, // Total ZRAX yang di-claim oleh warga yang dibantu
) uint64 {
	ambassador, exists := ubi.Ambassadors[ambassadorID]
	if !exists {
		return 0
	}

	// 1% commission
	commission := totalHelped / 100

	ambassador.TotalCommission += commission
	ambassador.LastActive = time.Now()

	fmt.Printf("💰 Commission paid: %s received %d ZRAX (1%% of %d ZRAX)\n",
		ambassador.Name, commission/1e8, totalHelped/1e8)

	return commission
}

// ============================================================================
// SMS CLAIMS - Untuk feature phone users
// ============================================================================

// RegisterSMS - Daftar SMS claim untuk feature phone
func (ubi *UBISystem) RegisterSMS(
	humanID string,
	phoneNumber string,
	pin string,
) error {
	profile, exists := ubi.Humans[humanID]
	if !exists {
		return errors.New("human not registered")
	}

	// Validate PIN (4-6 digits)
	if len(pin) < 4 || len(pin) > 6 {
		return errors.New("PIN must be 4-6 digits")
	}

	// Check if phone already registered
	for _, sms := range ubi.SMSClaims {
		if sms.PhoneNumber == phoneNumber {
			return errors.New("phone number already registered")
		}
	}

	pinHash, err := hashPIN(pin)
	if err != nil {
		return err
	}
	smsClaim := &SMSClaim{
		PhoneNumber: phoneNumber,
		HumanID:     humanID,
		PIN:         pinHash,
		Verified:    true,
		CreatedAt:   time.Now(),
	}

	ubi.SMSClaims[phoneNumber] = smsClaim
	profile.RegisteredVia = "sms"

	fmt.Printf("📱 SMS registered: %s (UBI ID: %s, PIN: ****)\n",
		phoneNumber, humanID[:8])
	fmt.Printf("💬 Cara claim: kirim CLAIM + UBI ID + PIN Anda ke nomor layanan UBI\n")

	return nil
}

// ProcessSMSClaim - Process claim dari SMS
func (ubi *UBISystem) ProcessSMSClaim(
	phoneNumber string,
	humanID string,
	pin string,
) (uint64, string, error) {
	smsClaim, exists := ubi.SMSClaims[phoneNumber]
	if !exists {
		return 0, "", errors.New("phone not registered")
	}

	// Verify PIN
	if !verifyPIN(smsClaim.PIN, pin) {
		return 0, "", errors.New("PIN salah")
	}

	// Verify humanID matches
	if smsClaim.HumanID != humanID {
		return 0, "", errors.New("UBI ID tidak cocok")
	}

	// Check if already claimed today
	now := time.Now()
	if smsClaim.LastClaim.Day() == now.Day() &&
		smsClaim.LastClaim.Month() == now.Month() &&
		smsClaim.LastClaim.Year() == now.Year() {
		return 0, "", errors.New("sudah claim hari ini")
	}

	profile, exists := ubi.Humans[humanID]
	if !exists {
		return 0, "", errors.New("human not registered")
	}

	// Claim UBI
	amount, txHash, err := ubi.ClaimDailyUBI(humanID, profile.Address)
	if err != nil {
		return 0, "", err
	}

	smsClaim.LastClaim = now

	// No SMS provider is configured in this package; the confirmation
	// text is built for the caller to deliver, never claimed as sent.
	smsMessage := fmt.Sprintf(
		"✅ Claim sukses! %d ZRAX masuk ke wallet Anda. "+
			"Saldo: %d ZRAX (~Rp %d). "+
			"Tarik tunai: datang ke warung UBI terdekat.",
		amount/1e8,
		profile.TotalClaimed/1e8,
		(profile.TotalClaimed/1e8)*1000, // Asumsi 1 ZRAX = Rp 1000
	)
	_ = smsMessage // caller delivers; no provider configured here

	fmt.Printf("📲 SMS claim: %s claimed %d ZRAX (balance: %d ZRAX)\n",
		phoneNumber, amount/1e8, profile.TotalClaimed/1e8)

	return amount, txHash, nil
}

// GetSMSBalance - Cek saldo via SMS
func (ubi *UBISystem) GetSMSBalance(phoneNumber string, pin string) (uint64, error) {
	smsClaim, exists := ubi.SMSClaims[phoneNumber]
	if !exists {
		return 0, errors.New("phone not registered")
	}

	if !verifyPIN(smsClaim.PIN, pin) {
		return 0, errors.New("PIN salah")
	}

	profile, exists := ubi.Humans[smsClaim.HumanID]
	if !exists {
		return 0, errors.New("human not registered")
	}

	return profile.TotalClaimed, nil
}
