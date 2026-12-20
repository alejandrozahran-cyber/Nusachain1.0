package ubi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// RPC endpoints for UBI system
// Provides HTTP API for registration, claiming, and queries

type UBIRPCServer struct {
	UBISystem          *UBISystem
	DistributionEngine *DistributionEngine
	Port               int
	Server             *http.Server
}

func NewUBIRPCServer(ubiSystem *UBISystem, distEngine *DistributionEngine, port int) *UBIRPCServer {
	return &UBIRPCServer{
		UBISystem:          ubiSystem,
		DistributionEngine: distEngine,
		Port:               port,
	}
}

// Start RPC server
func (rpc *UBIRPCServer) Start() error {
	mux := http.NewServeMux()

	// Registration endpoints
	mux.HandleFunc("/ubi/register", rpc.handleRegister)
	mux.HandleFunc("/ubi/verify", rpc.handleVerify)

	// Claiming endpoints
	mux.HandleFunc("/ubi/claim", rpc.handleClaim)
	mux.HandleFunc("/ubi/canClaim", rpc.handleCanClaim)

	// Query endpoints
	mux.HandleFunc("/ubi/profile", rpc.handleGetProfile)
	mux.HandleFunc("/ubi/statistics", rpc.handleGetStatistics)
	mux.HandleFunc("/ubi/history", rpc.handleGetHistory)
	mux.HandleFunc("/ubi/pool", rpc.handleGetPoolInfo)

	// Health check
	mux.HandleFunc("/ubi/health", rpc.handleHealth)

	rpc.Server = &http.Server{
		Addr:    fmt.Sprintf(":%d", rpc.Port),
		Handler: mux,
	}

	fmt.Printf("🚀 UBI RPC server starting on port %d\n", rpc.Port)

	return rpc.Server.ListenAndServe()
}

// ================================
// REGISTRATION ENDPOINTS
// ================================

type RegisterRequest struct {
	Address            string                  `json:"address"`
	PublicKey          string                  `json:"public_key"`
	BiometricData      BiometricDataJSON       `json:"biometric_data"`
	VerificationProofs []VerificationProofJSON `json:"verification_proofs"`
}

type BiometricDataJSON struct {
	FacialImage   string            `json:"facial_image"`          // base64
	LivenessVideo string            `json:"liveness_video"`        // base64
	IrisScan      string            `json:"iris_scan,omitempty"`   // base64
	Fingerprint   string            `json:"fingerprint,omitempty"` // base64
	Metadata      map[string]string `json:"metadata"`
}

type VerificationProofJSON struct {
	Type      string                 `json:"type"`
	Provider  string                 `json:"provider"`
	Proof     string                 `json:"proof"`
	Timestamp string                 `json:"timestamp"`
	Metadata  map[string]interface{} `json:"metadata"`
}

type RegisterResponse struct {
	Success           bool   `json:"success"`
	HumanID           string `json:"human_id,omitempty"`
	Message           string `json:"message"`
	VerificationScore int    `json:"verification_score,omitempty"`
}

func (rpc *UBIRPCServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondJSON(w, RegisterResponse{
			Success: false,
			Message: fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	// Convert JSON to internal types
	biometricData := BiometricData{
		FacialImage:   []byte(req.BiometricData.FacialImage),
		LivenessVideo: []byte(req.BiometricData.LivenessVideo),
		IrisScan:      []byte(req.BiometricData.IrisScan),
		Fingerprint:   []byte(req.BiometricData.Fingerprint),
		Metadata:      req.BiometricData.Metadata,
	}

	var verificationProofs []VerificationProof
	for _, p := range req.VerificationProofs {
		timestamp, _ := time.Parse(time.RFC3339, p.Timestamp)
		verificationProofs = append(verificationProofs, VerificationProof{
			Type:      p.Type,
			Provider:  p.Provider,
			Proof:     p.Proof,
			Timestamp: timestamp,
			Metadata:  p.Metadata,
		})
	}

	// Register human
	profile, err := rpc.UBISystem.RegisterHuman(
		req.Address,
		req.PublicKey,
		biometricData,
		verificationProofs,
	)

	if err != nil {
		respondJSON(w, RegisterResponse{
			Success: false,
			Message: fmt.Sprintf("Registration failed: %v", err),
		})
		return
	}

	respondJSON(w, RegisterResponse{
		Success:           true,
		HumanID:           profile.ID,
		Message:           "Registration successful",
		VerificationScore: profile.ReputationScore,
	})
}

func (rpc *UBIRPCServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	// Endpoint for additional verification methods
	// WorldID, Gitcoin Passport, BrightID, etc.

	respondJSON(w, map[string]interface{}{
		"success": true,
		"message": "Verification methods available",
		"methods": []string{"WorldID", "GitcoinPassport", "BrightID", "ProofOfHumanity"},
	})
}

// ================================
// CLAIMING ENDPOINTS
// ================================

type ClaimRequest struct {
	HumanID   string `json:"human_id"`
	Address   string `json:"address"`
	Signature string `json:"signature"`
}

type ClaimResponse struct {
	Success         bool   `json:"success"`
	Amount          uint64 `json:"amount"`
	TransactionHash string `json:"transaction_hash,omitempty"`
	Message         string `json:"message"`
	NextClaimTime   string `json:"next_claim_time,omitempty"`
	ClaimStreak     int    `json:"claim_streak,omitempty"`
}

func (rpc *UBIRPCServer) handleClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ClaimRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondJSON(w, ClaimResponse{
			Success: false,
			Message: fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	// Verify signature
	// Production: Implement actual signature verification
	// ... implementation here ...

	// Process claim through distribution engine
	amount, txHash, err := rpc.DistributionEngine.ProcessClaim(req.HumanID, req.Address)

	if err != nil {
		respondJSON(w, ClaimResponse{
			Success: false,
			Message: fmt.Sprintf("Claim failed: %v", err),
		})
		return
	}

	// Get profile for additional info
	profile := rpc.UBISystem.VerifiedHumans[req.HumanID]
	nextClaimTime := profile.LastClaimDate.Add(24 * time.Hour)

	respondJSON(w, ClaimResponse{
		Success:         true,
		Amount:          amount,
		TransactionHash: txHash,
		Message:         "UBI claimed successfully",
		NextClaimTime:   nextClaimTime.Format(time.RFC3339),
		ClaimStreak:     profile.ClaimStreak,
	})
}

type CanClaimRequest struct {
	HumanID string `json:"human_id"`
}

type CanClaimResponse struct {
	CanClaim        bool   `json:"can_claim"`
	Reason          string `json:"reason,omitempty"`
	NextClaimTime   string `json:"next_claim_time,omitempty"`
	EstimatedAmount uint64 `json:"estimated_amount,omitempty"`
	ClaimStreak     int    `json:"claim_streak,omitempty"`
}

func (rpc *UBIRPCServer) handleCanClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req CanClaimRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondJSON(w, CanClaimResponse{
			CanClaim: false,
			Reason:   fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	// Get profile
	profile, exists := rpc.UBISystem.VerifiedHumans[req.HumanID]
	if !exists {
		respondJSON(w, CanClaimResponse{
			CanClaim: false,
			Reason:   "Human not registered",
		})
		return
	}

	// Check if can claim today
	today := time.Now().Truncate(24 * time.Hour)
	lastClaim := profile.LastClaimDate.Truncate(24 * time.Hour)

	canClaim := !today.Equal(lastClaim)

	if canClaim {
		// Estimate amount
		estimatedAmount := rpc.DistributionEngine.UBISystem.CalculateGraduatedUBI(
			profile)
		estimatedAmount = rpc.DistributionEngine.UBISystem.applyBonuses(profile, estimatedAmount, today, lastClaim)

		respondJSON(w, CanClaimResponse{
			CanClaim:        true,
			EstimatedAmount: estimatedAmount,
			ClaimStreak:     profile.ClaimStreak,
		})
	} else {
		nextClaimTime := profile.LastClaimDate.Add(24 * time.Hour)

		respondJSON(w, CanClaimResponse{
			CanClaim:      false,
			Reason:        "Already claimed today",
			NextClaimTime: nextClaimTime.Format(time.RFC3339),
			ClaimStreak:   profile.ClaimStreak,
		})
	}
}

// ================================
// QUERY ENDPOINTS
// ================================

type ProfileRequest struct {
	HumanID string `json:"human_id,omitempty"`
	Address string `json:"address,omitempty"`
}

type ProfileResponse struct {
	Success bool              `json:"success"`
	Profile *HumanProfileJSON `json:"profile,omitempty"`
	Message string            `json:"message,omitempty"`
}

type HumanProfileJSON struct {
	ID         string `json:"id"`
	Address    string `json:"address"`
	Verified   bool   `json:"verified"`
	VerifiedAt string `json:"verified_at"`

	LastClaimDate string `json:"last_claim_date"`
	TotalClaimed  uint64 `json:"total_claimed"`
	ClaimStreak   int    `json:"claim_streak"`
	MissedDays    int    `json:"missed_days"`

	ReputationScore int     `json:"reputation_score"`
	TrustLevel      int     `json:"trust_level"`
	SybilSuspicion  float64 `json:"sybil_suspicion"`

	DaysActive int  `json:"days_active"`
	IsActive   bool `json:"is_active"`
	IsFrozen   bool `json:"is_frozen"`

	VerificationMethods []string `json:"verification_methods"`
}

func (rpc *UBIRPCServer) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondJSON(w, ProfileResponse{
			Success: false,
			Message: fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	// Find profile by HumanID or Address
	var profile *HumanProfile
	if req.HumanID != "" {
		profile = rpc.UBISystem.VerifiedHumans[req.HumanID]
	} else if req.Address != "" {
		for _, p := range rpc.UBISystem.VerifiedHumans {
			if p.Address == req.Address {
				profile = p
				break
			}
		}
	}

	if profile == nil {
		respondJSON(w, ProfileResponse{
			Success: false,
			Message: "Profile not found",
		})
		return
	}

	// Convert to JSON response
	profileJSON := &HumanProfileJSON{
		ID:                  profile.ID,
		Address:             profile.Address,
		Verified:            profile.Verified,
		VerifiedAt:          profile.VerifiedAt.Format(time.RFC3339),
		LastClaimDate:       profile.LastClaimDate.Format(time.RFC3339),
		TotalClaimed:        profile.TotalClaimed,
		ClaimStreak:         profile.ClaimStreak,
		MissedDays:          profile.MissedDays,
		ReputationScore:     profile.ReputationScore,
		TrustLevel:          profile.TrustLevel,
		SybilSuspicion:      profile.SybilSuspicion,
		DaysActive:          profile.DaysActive,
		IsActive:            profile.IsActive,
		IsFrozen:            profile.IsFrozen,
		VerificationMethods: []string{},
	}

	// Add verification methods
	if profile.WorldIDVerified {
		profileJSON.VerificationMethods = append(profileJSON.VerificationMethods, "WorldID")
	}
	if profile.GitcoinPassport {
		profileJSON.VerificationMethods = append(profileJSON.VerificationMethods, "GitcoinPassport")
	}
	if profile.BrightIDVerified {
		profileJSON.VerificationMethods = append(profileJSON.VerificationMethods, "BrightID")
	}
	if profile.ProofOfHumanity {
		profileJSON.VerificationMethods = append(profileJSON.VerificationMethods, "ProofOfHumanity")
	}

	respondJSON(w, ProfileResponse{
		Success: true,
		Profile: profileJSON,
	})
}

func (rpc *UBIRPCServer) handleGetStatistics(w http.ResponseWriter, r *http.Request) {
	stats := rpc.UBISystem.GetStatistics()
	distStats := rpc.DistributionEngine.GetStatistics()

	// Merge statistics
	combined := make(map[string]interface{})
	for k, v := range stats {
		combined[k] = v
	}
	for k, v := range distStats {
		combined[k] = v
	}

	respondJSON(w, map[string]interface{}{
		"success":    true,
		"statistics": combined,
	})
}

type HistoryRequest struct {
	HumanID string `json:"human_id,omitempty"`
	Address string `json:"address,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

type HistoryResponse struct {
	Success      bool                     `json:"success"`
	Records      []DistributionRecordJSON `json:"records,omitempty"`
	TotalRecords int                      `json:"total_records"`
	Message      string                   `json:"message,omitempty"`
}

type DistributionRecordJSON struct {
	Date            string `json:"date"`
	HumanID         string `json:"human_id"`
	Address         string `json:"address"`
	Amount          uint64 `json:"amount"`
	TransactionHash string `json:"transaction_hash"`
}

func (rpc *UBIRPCServer) handleGetHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req HistoryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondJSON(w, HistoryResponse{
			Success: false,
			Message: fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	if req.Limit == 0 {
		req.Limit = 100 // Default limit
	}

	// Filter records
	var filteredRecords []DistributionRecord
	for _, record := range rpc.UBISystem.DistributionHistory {
		if req.HumanID != "" && record.HumanID != req.HumanID {
			continue
		}
		if req.Address != "" && record.Address != req.Address {
			continue
		}
		filteredRecords = append(filteredRecords, record)

		if len(filteredRecords) >= req.Limit {
			break
		}
	}

	// Convert to JSON
	var recordsJSON []DistributionRecordJSON
	for _, record := range filteredRecords {
		recordsJSON = append(recordsJSON, DistributionRecordJSON{
			Date:            record.Date.Format(time.RFC3339),
			HumanID:         record.HumanID,
			Address:         record.Address,
			Amount:          record.Amount,
			TransactionHash: record.TransactionHash,
		})
	}

	respondJSON(w, HistoryResponse{
		Success:      true,
		Records:      recordsJSON,
		TotalRecords: len(filteredRecords),
	})
}

func (rpc *UBIRPCServer) handleGetPoolInfo(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, map[string]interface{}{
		"success":            true,
		"pool_remaining":     rpc.UBISystem.UBIPool / 1e8,
		"daily_distribution": rpc.UBISystem.DailyDistribution / 1e8,
		"total_distributed":  rpc.UBISystem.TotalDistributed / 1e8,
		"emergency_reserve":  rpc.DistributionEngine.UBISystem.EmergencyReserve / 1e8,
		"daily_limit":        rpc.DistributionEngine.DailyLimit / 1e8,
		"current_day_total":  rpc.DistributionEngine.CurrentDayTotal / 1e8,
		"verified_humans":    len(rpc.UBISystem.VerifiedHumans),
	})
}

func (rpc *UBIRPCServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, map[string]interface{}{
		"success":        true,
		"status":         "healthy",
		"timestamp":      time.Now().Format(time.RFC3339),
		"engine_running": rpc.DistributionEngine.IsRunning,
	})
}

// Helper function to respond with JSON
func respondJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}
