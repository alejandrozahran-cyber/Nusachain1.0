package ubi

import (
	"fmt"
	"sync"
	"time"
)

// UBI Distribution Engine
// Handles daily distribution, scheduling, and pool management

type DistributionEngine struct {
	UBISystem *UBISystem

	// Distribution schedule
	DistributionTime time.Time
	ScheduleInterval time.Duration
	IsRunning        bool

	// Pool management
	DailyLimit   uint64
	MonthlyLimit uint64
	YearlyLimit  uint64

	CurrentDayTotal   uint64
	CurrentMonthTotal uint64
	CurrentYearTotal  uint64

	// Auto-replenishment
	AutoRefill      bool
	RefillSource    string
	RefillThreshold uint64
	RefillAmount    uint64

	// Mutex for thread safety
	mu sync.RWMutex

	// Statistics
	Stats *DistributionStats
}

type DistributionStats struct {
	TotalClaims      uint64
	SuccessfulClaims uint64
	FailedClaims     uint64
	TotalAmount      uint64

	ClaimsByDay   map[string]uint64
	ClaimsByMonth map[string]uint64

	AverageClaimTime time.Duration
	PeakClaimHour    int

	UniqueClaimers map[string]bool
	ReturnRate     float64
}

func NewDistributionEngine(ubiSystem *UBISystem) *DistributionEngine {
	return &DistributionEngine{
		UBISystem:        ubiSystem,
		DistributionTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScheduleInterval: 24 * time.Hour,
		IsRunning:        false,

		DailyLimit:   1_000_000 * 1e8,   // 1M NUSA/day max
		MonthlyLimit: 30_000_000 * 1e8,  // 30M NUSA/month max
		YearlyLimit:  360_000_000 * 1e8, // 360M NUSA/year max

		CurrentDayTotal:   0,
		CurrentMonthTotal: 0,
		CurrentYearTotal:  0,

		AutoRefill:      true,
		RefillSource:    "treasury",
		RefillThreshold: 10_000_000 * 1e8, // Refill when < 10M
		RefillAmount:    50_000_000 * 1e8, // Refill 50M

		Stats: NewDistributionStats(),
	}
}

func NewDistributionStats() *DistributionStats {
	return &DistributionStats{
		ClaimsByDay:    make(map[string]uint64),
		ClaimsByMonth:  make(map[string]uint64),
		UniqueClaimers: make(map[string]bool),
	}
}

// Start distribution engine
func (de *DistributionEngine) Start() {
	de.mu.Lock()
	de.IsRunning = true
	de.mu.Unlock()

	fmt.Println("🚀 UBI Distribution Engine started")

	go de.runDistributionLoop()
	go de.runPoolMonitor()
	go de.runStatisticsCollector()
}

// Stop distribution engine
func (de *DistributionEngine) Stop() {
	de.mu.Lock()
	de.IsRunning = false
	de.mu.Unlock()

	fmt.Println("🛑 UBI Distribution Engine stopped")
}

// Main distribution loop
func (de *DistributionEngine) runDistributionLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for range ticker.C {
		de.mu.RLock()
		running := de.IsRunning
		de.mu.RUnlock()

		if !running {
			return
		}

		// Check if it's time for daily reset
		now := time.Now()
		if de.shouldResetDaily(now) {
			de.resetDailyCounters()
		}

		// Check if it's time for monthly reset
		if de.shouldResetMonthly(now) {
			de.resetMonthlyCounters()
		}

		// Check pool health
		de.checkPoolHealth()
	}
}

// Monitor pool levels
func (de *DistributionEngine) runPoolMonitor() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		de.mu.RLock()
		running := de.IsRunning
		de.mu.RUnlock()

		if !running {
			return
		}

		// Check if pool needs refilling
		if de.AutoRefill {
			currentPool := de.UBISystem.UBIPool
			if currentPool < de.RefillThreshold {
				de.refillPool()
			}
		}

		// Log pool status
		de.logPoolStatus()
	}
}

// Collect statistics
func (de *DistributionEngine) runStatisticsCollector() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		de.mu.RLock()
		running := de.IsRunning
		de.mu.RUnlock()

		if !running {
			return
		}

		de.updateStatistics()
	}
}

// Process claim with limits check
func (de *DistributionEngine) ProcessClaim(humanID, address string) (uint64, string, error) {
	de.mu.Lock()
	defer de.mu.Unlock()

	startTime := time.Now()

	// Check daily limit
	if de.CurrentDayTotal >= de.DailyLimit {
		de.Stats.FailedClaims++
		return 0, "", fmt.Errorf("daily distribution limit reached")
	}

	// Check monthly limit
	if de.CurrentMonthTotal >= de.MonthlyLimit {
		de.Stats.FailedClaims++
		return 0, "", fmt.Errorf("monthly distribution limit reached")
	}

	// Check yearly limit
	if de.CurrentYearTotal >= de.YearlyLimit {
		de.Stats.FailedClaims++
		return 0, "", fmt.Errorf("yearly distribution limit reached")
	}

	// Process claim
	amount, txHash, err := de.UBISystem.ClaimDailyUBI(humanID, address)
	if err != nil {
		de.Stats.FailedClaims++
		return 0, "", err
	}

	// Update counters
	de.CurrentDayTotal += amount
	de.CurrentMonthTotal += amount
	de.CurrentYearTotal += amount

	// Update statistics
	de.Stats.TotalClaims++
	de.Stats.SuccessfulClaims++
	de.Stats.TotalAmount += amount
	de.Stats.UniqueClaimers[humanID] = true

	claimTime := time.Since(startTime)
	de.Stats.AverageClaimTime = (de.Stats.AverageClaimTime + claimTime) / 2

	// Track by day
	dayKey := time.Now().Format("2006-01-02")
	de.Stats.ClaimsByDay[dayKey]++

	// Track by month
	monthKey := time.Now().Format("2006-01")
	de.Stats.ClaimsByMonth[monthKey]++

	fmt.Printf("💰 UBI processed: %d NUSA to %s (day total: %d/%d)\n",
		amount/1e8, humanID[:16], de.CurrentDayTotal/1e8, de.DailyLimit/1e8)

	return amount, txHash, nil
}

// Reset daily counters
func (de *DistributionEngine) resetDailyCounters() {
	de.mu.Lock()
	defer de.mu.Unlock()

	fmt.Printf("🔄 Daily reset: distributed %d NUSA today\n", de.CurrentDayTotal/1e8)

	de.CurrentDayTotal = 0
}

// Reset monthly counters
func (de *DistributionEngine) resetMonthlyCounters() {
	de.mu.Lock()
	defer de.mu.Unlock()

	fmt.Printf("🔄 Monthly reset: distributed %d NUSA this month\n", de.CurrentMonthTotal/1e8)

	de.CurrentMonthTotal = 0
}

// Check if should reset daily
func (de *DistributionEngine) shouldResetDaily(now time.Time) bool {
	// Reset at midnight UTC
	if now.Hour() == 0 && now.Minute() < 5 {
		return true
	}
	return false
}

// Check if should reset monthly
func (de *DistributionEngine) shouldResetMonthly(now time.Time) bool {
	// Reset on first day of month
	if now.Day() == 1 && now.Hour() == 0 && now.Minute() < 5 {
		return true
	}
	return false
}

// Check pool health
func (de *DistributionEngine) checkPoolHealth() {
	pool := de.UBISystem.UBIPool

	if pool < 5_000_000*1e8 {
		fmt.Printf("⚠️ UBI pool critically low: %d NUSA remaining\n", pool/1e8)
	} else if pool < 10_000_000*1e8 {
		fmt.Printf("⚡ UBI pool low: %d NUSA remaining\n", pool/1e8)
	}
}

// Refill pool
func (de *DistributionEngine) refillPool() {
	de.mu.Lock()
	defer de.mu.Unlock()

	fmt.Printf("💵 Refilling UBI pool: +%d NUSA from %s\n",
		de.RefillAmount/1e8, de.RefillSource)

	de.UBISystem.UBIPool += de.RefillAmount
}

// Log pool status
func (de *DistributionEngine) logPoolStatus() {
	pool := de.UBISystem.UBIPool
	percentage := float64(pool) / float64(50_000_000*1e8) * 100

	fmt.Printf("📊 UBI Pool: %d NUSA (%.1f%% of capacity)\n",
		pool/1e8, percentage)
}

// Update statistics
func (de *DistributionEngine) updateStatistics() {
	de.mu.Lock()
	defer de.mu.Unlock()

	// Calculate return rate (users who claimed again)
	totalUsers := len(de.UBISystem.VerifiedHumans)
	uniqueClaimers := len(de.Stats.UniqueClaimers)

	if totalUsers > 0 {
		de.Stats.ReturnRate = float64(uniqueClaimers) / float64(totalUsers) * 100
	}

	// Find peak claim hour
	// ... implementation here ...
}

// Get current statistics
func (de *DistributionEngine) GetStatistics() map[string]interface{} {
	de.mu.RLock()
	defer de.mu.RUnlock()

	return map[string]interface{}{
		"total_claims":      de.Stats.TotalClaims,
		"successful_claims": de.Stats.SuccessfulClaims,
		"failed_claims":     de.Stats.FailedClaims,
		"total_amount":      de.Stats.TotalAmount / 1e8,
		"unique_claimers":   len(de.Stats.UniqueClaimers),
		"return_rate":       fmt.Sprintf("%.2f%%", de.Stats.ReturnRate),
		"avg_claim_time":    de.Stats.AverageClaimTime.Milliseconds(),

		"current_day_total":   de.CurrentDayTotal / 1e8,
		"current_month_total": de.CurrentMonthTotal / 1e8,
		"current_year_total":  de.CurrentYearTotal / 1e8,

		"daily_limit":   de.DailyLimit / 1e8,
		"monthly_limit": de.MonthlyLimit / 1e8,
		"yearly_limit":  de.YearlyLimit / 1e8,

		"pool_remaining": de.UBISystem.UBIPool / 1e8,
	}
}

// ================================
// SMART DISTRIBUTION STRATEGIES
// ================================

type DistributionStrategy struct {
	Name        string
	Description string
	Algorithm   func(*HumanProfile) uint64
}

// Geographic-based distribution (higher UBI for low-GDP regions)
func GeographicStrategy(profile *HumanProfile, baseAmount uint64) uint64 {
	// Production: Get country from geolocation
	// Adjust amount based on local purchasing power

	countryMultiplier := 1.0
	// Example:
	// - Low GDP countries (Africa, Southeast Asia): 2.0x
	// - Medium GDP countries (Latin America, Eastern Europe): 1.5x
	// - High GDP countries (US, Europe, Japan): 1.0x

	return uint64(float64(baseAmount) * countryMultiplier)
}

// Need-based distribution (higher UBI for verified low-income)
func NeedBasedStrategy(profile *HumanProfile, baseAmount uint64) uint64 {
	// Production: Verify income via:
	// - Bank account integration
	// - Employment verification
	// - Tax records (privacy-preserving)

	needMultiplier := 1.0
	// Example:
	// - No income: 3.0x
	// - Low income (<$1000/month): 2.0x
	// - Medium income ($1000-$5000): 1.0x
	// - High income (>$5000): 0.5x

	return uint64(float64(baseAmount) * needMultiplier)
}

// Contribution-based distribution (higher UBI for community contributors)
func ContributionStrategy(profile *HumanProfile, baseAmount uint64) uint64 {
	contributionBonus := 0.0

	// Bonus for:
	// - Running validator node: +20%
	// - Contributing to governance: +10%
	// - Referring new verified humans: +5% per referral
	// - Active transaction usage: +10%

	if profile.TransactionCount > 100 {
		contributionBonus += 0.10
	}

	if profile.ReputationScore > 150 {
		contributionBonus += 0.10
	}

	return uint64(float64(baseAmount) * (1.0 + contributionBonus))
}

// ================================
// FRAUD DETECTION
// ================================

type FraudDetector struct {
	SuspiciousPatterns []SuspiciousPattern
	MLModel            *MLFraudModel
	AlertThreshold     float64
}

type SuspiciousPattern struct {
	Type        string
	Description string
	Score       float64
	Indicators  []string
}

type MLFraudModel struct {
	ModelPath         string
	Accuracy          float64
	FalsePositiveRate float64
}

func NewFraudDetector() *FraudDetector {
	return &FraudDetector{
		SuspiciousPatterns: []SuspiciousPattern{
			{
				Type:        "rapid_claims",
				Description: "Claims from multiple accounts in short time",
				Score:       0.7,
				Indicators:  []string{"same_ip", "same_device", "timing_pattern"},
			},
			{
				Type:        "identity_theft",
				Description: "Biometric similarity to existing account",
				Score:       0.9,
				Indicators:  []string{"biometric_match", "behavior_anomaly"},
			},
			{
				Type:        "synthetic_identity",
				Description: "AI-generated or manipulated biometric data",
				Score:       0.95,
				Indicators:  []string{"deepfake_detection", "quality_anomaly"},
			},
		},
		MLModel: &MLFraudModel{
			ModelPath:         "/models/fraud_detection_v2.pkl",
			Accuracy:          0.94,
			FalsePositiveRate: 0.02,
		},
		AlertThreshold: 0.7,
	}
}

// Detect fraud in claim attempt
func (fd *FraudDetector) DetectFraud(profile *HumanProfile, claimRequest *FraudClaimRequest) (bool, string, float64) {
	suspicionScore := 0.0
	reasons := []string{}

	// Pattern 1: Too regular claiming (bot-like)
	if profile.ClaimStreak > 365 && profile.MissedDays == 0 {
		suspicionScore += 0.3
		reasons = append(reasons, "perfect_claim_pattern")
	}

	// Pattern 2: No real usage (only claims UBI)
	if profile.DaysActive > 30 && profile.TransactionCount < 3 {
		suspicionScore += 0.4
		reasons = append(reasons, "no_real_usage")
	}

	// Pattern 3: Device fingerprint matches other accounts
	// ... implementation here ...

	// Pattern 4: IP address changes frequently
	// ... implementation here ...

	// Pattern 5: Biometric similarity to flagged accounts
	// ... implementation here ...

	isFraud := suspicionScore >= fd.AlertThreshold
	reasonStr := ""
	for i, r := range reasons {
		if i > 0 {
			reasonStr += ", "
		}
		reasonStr += r
	}

	if isFraud {
		fmt.Printf("🚨 Fraud detected: %s (score: %.2f, reasons: %s)\n",
			profile.ID[:16], suspicionScore, reasonStr)
	}

	return isFraud, reasonStr, suspicionScore
}

type FraudClaimRequest struct {
	HumanID           string
	Address           string
	Timestamp         time.Time
	IPAddress         string
	DeviceFingerprint string
	Geolocation       string
}
