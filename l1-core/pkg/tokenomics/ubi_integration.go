package tokenomics

import (
	"fmt"

	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/ubi"
)

// UBI Integration with Tokenomics
// Connects UBI system to token supply and economics

type UBIIntegration struct {
	TokenomicsEngine   *TokenomicsEngine
	UBISystem          *ubi.UBISystem
	DistributionEngine *ubi.DistributionEngine

	// Supply allocation
	TotalUBIBudget  uint64 // Total tokens allocated for UBI program
	UsedUBIBudget   uint64 // Already distributed
	RemainingBudget uint64 // Remaining for future distribution

	// Funding strategy
	FundingStrategy string  // "pre-allocated", "inflation-funded", "hybrid"
	InflationForUBI float64 // % of inflation directed to UBI
	TreasuryForUBI  float64 // % of treasury for UBI

	// Economics impact
	UBIVelocityBoost    float64 // UBI typically increases velocity
	CirculationIncrease float64 // UBI increases circulating supply
}

func NewUBIIntegration(
	tokenomics *TokenomicsEngine,
	ubiSystem *ubi.UBISystem,
	distEngine *ubi.DistributionEngine,
) *UBIIntegration {
	return &UBIIntegration{
		TokenomicsEngine:   tokenomics,
		UBISystem:          ubiSystem,
		DistributionEngine: distEngine,

		// NO pre-allocation! UBI pool funded sustainably
		TotalUBIBudget:  0, // Starts at 0, grows from mining tax
		UsedUBIBudget:   0,
		RemainingBudget: 0,

		FundingStrategy: "sustainable", // Mining tax (2%) + tx fees (30%)
		InflationForUBI: 0.02,          // 2% of mining rewards
		TreasuryForUBI:  0.30,          // 30% of transaction fees

		UBIVelocityBoost:    1.5,  // UBI recipients spend 50% more
		CirculationIncrease: 0.01, // UBI adds ~1% to circulation
	}
}

// Fund UBI pool from sustainable sources (mining tax + tx fees)
func (ui *UBIIntegration) FundUBIPool() error {
	// Strategy 1: Mining tax (2% of block rewards)
	currentPhase := ui.TokenomicsEngine.SupplySchedule.Phases[ui.TokenomicsEngine.SupplySchedule.CurrentPhase]
	miningTaxContribution := uint64(float64(currentPhase.BlockReward) * ui.InflationForUBI)

	// Strategy 2: Transaction fees (30% to UBI pool)
	feeContribution := uint64(float64(ui.TokenomicsEngine.Treasury) * ui.TreasuryForUBI)

	// Strategy 3: Smart contract deployment fees (1%)
	contractFeeContribution := uint64(0) // Calculate from contract fees

	totalFunding := miningTaxContribution + feeContribution + contractFeeContribution

	// Transfer to UBI pool
	if totalFunding > 0 {
		ui.UBISystem.UBIPool += totalFunding
		ui.TotalUBIBudget += totalFunding // Pool grows over time
		ui.RemainingBudget += totalFunding

		fmt.Printf("🌱 UBI pool funded sustainably: +%d ZRAX (Mining: %d, Fees: %d, Contracts: %d)\n",
			totalFunding/1e8, miningTaxContribution/1e8, feeContribution/1e8, contractFeeContribution/1e8)
	}

	return nil
}

// Update tokenomics after UBI distribution
func (ui *UBIIntegration) UpdateAfterDistribution(distributedAmount uint64) {
	// Update circulating supply (UBI increases circulation)
	ui.TokenomicsEngine.CirculatingSupply += distributedAmount

	// Update used budget
	ui.UsedUBIBudget += distributedAmount
	ui.RemainingBudget -= distributedAmount

	// Update velocity (UBI recipients typically spend quickly)
	ui.TokenomicsEngine.VelocityTracker.TokenVelocity *= ui.UBIVelocityBoost

	fmt.Printf("📊 Tokenomics updated: +%d ZRAX to circulation (UBI impact)\n", distributedAmount/1e8)
}

// Calculate UBI sustainability
func (ui *UBIIntegration) CalculateSustainability() map[string]interface{} {
	// How many years can UBI program run with current budget?
	verifiedHumans := uint64(len(ui.UBISystem.VerifiedHumans))
	dailyDistribution := verifiedHumans * ui.UBISystem.DailyDistribution
	yearlyDistribution := dailyDistribution * 365

	yearsRemaining := float64(0)
	if yearlyDistribution > 0 {
		yearsRemaining = float64(ui.RemainingBudget) / float64(yearlyDistribution)
	}

	// Calculate coverage ratio
	targetUsers := ui.TokenomicsEngine.UBIMaxDailyUsers
	coverageRatio := float64(verifiedHumans) / float64(targetUsers) * 100

	// Budget utilization
	budgetUsed := float64(ui.UsedUBIBudget) / float64(ui.TotalUBIBudget) * 100

	return map[string]interface{}{
		"years_remaining":     fmt.Sprintf("%.2f", yearsRemaining),
		"daily_distribution":  dailyDistribution / 1e8,
		"yearly_distribution": yearlyDistribution / 1e8,
		"remaining_budget":    ui.RemainingBudget / 1e8,
		"budget_used_percent": fmt.Sprintf("%.2f%%", budgetUsed),
		"verified_humans":     verifiedHumans,
		"target_users":        targetUsers,
		"coverage_ratio":      fmt.Sprintf("%.2f%%", coverageRatio),
		"funding_strategy":    ui.FundingStrategy,
		"sustainable":         yearsRemaining > 10, // Need 10+ years
	}
}

// Economic impact analysis
func (ui *UBIIntegration) AnalyzeEconomicImpact() map[string]interface{} {
	totalDistributed := ui.UBISystem.TotalDistributed
	circulatingSupply := ui.TokenomicsEngine.CirculatingSupply

	// UBI as % of circulating supply
	ubiPercentage := float64(totalDistributed) / float64(circulatingSupply) * 100

	// Velocity impact
	velocityIncrease := (ui.TokenomicsEngine.VelocityTracker.TokenVelocity/
		ui.TokenomicsEngine.VelocityTracker.TargetVelocity - 1.0) * 100

	// Inflation impact (UBI adds to circulation = mild inflation)
	ubiInflationContribution := float64(ui.UBISystem.DailyDistribution) * 365.0 /
		float64(ui.TokenomicsEngine.CirculatingSupply) * 100

	return map[string]interface{}{
		"total_distributed":          totalDistributed / 1e8,
		"ubi_percent_of_supply":      fmt.Sprintf("%.4f%%", ubiPercentage),
		"velocity_increase":          fmt.Sprintf("%.2f%%", velocityIncrease),
		"ubi_inflation_contribution": fmt.Sprintf("%.4f%%", ubiInflationContribution),
		"circulation_boost":          fmt.Sprintf("%.2f%%", ui.CirculationIncrease*100),
	}
}

// Recommend UBI parameters based on tokenomics
func (ui *UBIIntegration) RecommendUBIParameters() map[string]interface{} {
	// Calculate optimal daily UBI based on:
	// 1. Target circulation increase
	// 2. Inflation budget
	// 3. User count projections

	targetUsers := ui.TokenomicsEngine.UBIMaxDailyUsers
	targetDailyBudget := ui.TokenomicsEngine.UBIAllocatedSupply / 365 / 20 // 20-year plan

	optimalDailyUBI := targetDailyBudget / targetUsers

	// Calculate sustainable claim frequency
	yearlyBudget := ui.RemainingBudget / 20 // Assume 20-year horizon
	sustainableFrequency := "daily"         // vs "weekly" or "monthly"

	if yearlyBudget < targetUsers*365*10*1e8 {
		sustainableFrequency = "weekly"
	}

	return map[string]interface{}{
		"recommended_daily_ubi": optimalDailyUBI / 1e8,
		"current_daily_ubi":     ui.UBISystem.DailyDistribution / 1e8,
		"target_daily_users":    targetUsers,
		"sustainable_frequency": sustainableFrequency,
		"recommended_pool_size": targetDailyBudget * 365 / 1e8,
		"current_pool_size":     ui.UBISystem.UBIPool / 1e8,
	}
}
