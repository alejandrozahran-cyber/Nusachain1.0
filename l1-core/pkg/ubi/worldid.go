package ubi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// WorldID Integration for Proof-of-Personhood
// Worldcoin's World ID is the most robust biometric verification

type WorldIDVerifier struct {
	AppID       string
	ActionID    string
	APIEndpoint string
	Client      *http.Client
}

type WorldIDProof struct {
	MerkleRoot        string `json:"merkle_root"`
	Nullifier         string `json:"nullifier"`
	Proof             string `json:"proof"`
	VerificationLevel string `json:"verification_level"`
}

type WorldIDVerifyRequest struct {
	MerkleRoot string `json:"merkle_root"`
	Nullifier  string `json:"nullifier"`
	Proof      string `json:"proof"`
	ActionID   string `json:"action_id"`
	Signal     string `json:"signal,omitempty"`
}

type WorldIDVerifyResponse struct {
	Success   bool   `json:"success"`
	Code      string `json:"code,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Attribute string `json:"attribute,omitempty"`
}

func NewWorldIDVerifier(appID, actionID string) *WorldIDVerifier {
	return &WorldIDVerifier{
		AppID:       appID,
		ActionID:    actionID,
		APIEndpoint: "https://developer.worldcoin.org/api/v1/verify",
		Client:      &http.Client{Timeout: 10 * time.Second},
	}
}

// Verify World ID proof
func (w *WorldIDVerifier) Verify(proof WorldIDProof, signal string) (bool, error) {
	request := WorldIDVerifyRequest{
		MerkleRoot: proof.MerkleRoot,
		Nullifier:  proof.Nullifier,
		Proof:      proof.Proof,
		ActionID:   w.ActionID,
		Signal:     signal,
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		return false, fmt.Errorf("failed to marshal request: %v", err)
	}

	req, err := http.NewRequest("POST", w.APIEndpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return false, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := w.Client.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("failed to read response: %v", err)
	}

	var result WorldIDVerifyResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %v", err)
	}

	if !result.Success {
		return false, fmt.Errorf("verification failed: %s - %s", result.Code, result.Detail)
	}

	fmt.Printf("✅ World ID verified: nullifier=%s\n", proof.Nullifier[:16])

	return true, nil
}

// ================================
// GITCOIN PASSPORT
// ================================

type GitcoinPassport struct {
	APIKey      string
	APIEndpoint string
	Client      *http.Client
}

type PassportScore struct {
	Address     string                 `json:"address"`
	Score       float64                `json:"score"`
	Status      string                 `json:"status"`
	LastUpdated string                 `json:"last_score_timestamp"`
	Evidence    map[string]interface{} `json:"evidence"`
}

func NewGitcoinPassport(apiKey string) *GitcoinPassport {
	return &GitcoinPassport{
		APIKey:      apiKey,
		APIEndpoint: "https://api.scorer.gitcoin.co",
		Client:      &http.Client{Timeout: 10 * time.Second},
	}
}

// Get Passport score for address
func (g *GitcoinPassport) GetScore(address string) (*PassportScore, error) {
	url := fmt.Sprintf("%s/registry/score/%s", g.APIEndpoint, address)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("X-API-KEY", g.APIKey)

	resp, err := g.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	var score PassportScore
	if err := json.Unmarshal(body, &score); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %v", err)
	}

	fmt.Printf("✅ Gitcoin Passport score: %.2f for %s\n", score.Score, address)

	return &score, nil
}

// Verify if score meets threshold
func (g *GitcoinPassport) MeetsThreshold(address string, threshold float64) (bool, error) {
	score, err := g.GetScore(address)
	if err != nil {
		return false, err
	}

	return score.Score >= threshold, nil
}

// ================================
// BRIGHTID
// ================================

type BrightIDVerifier struct {
	AppName string
	NodeURL string
	Context string
	Client  *http.Client
}

type BrightIDVerification struct {
	Unique     bool     `json:"unique"`
	Context    string   `json:"context"`
	ContextIDs []string `json:"contextIds"`
	Timestamp  int64    `json:"timestamp"`
	Sig        string   `json:"sig"`
}

func NewBrightIDVerifier(appName, context string) *BrightIDVerifier {
	return &BrightIDVerifier{
		AppName: appName,
		NodeURL: "https://app.brightid.org/node/v5",
		Context: context,
		Client:  &http.Client{Timeout: 10 * time.Second},
	}
}

// Verify BrightID user
func (b *BrightIDVerifier) Verify(contextID string) (*BrightIDVerification, error) {
	url := fmt.Sprintf("%s/verifications/%s/%s", b.NodeURL, b.Context, contextID)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	resp, err := b.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	var verification BrightIDVerification
	if err := json.Unmarshal(body, &verification); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %v", err)
	}

	if !verification.Unique {
		return nil, fmt.Errorf("user is not unique in BrightID")
	}

	fmt.Printf("✅ BrightID verified: %s\n", contextID)

	return &verification, nil
}

// ================================
// PROOF OF HUMANITY (Kleros)
// ================================

type ProofOfHumanityVerifier struct {
	ContractAddress string
	RPCURL          string
	Client          *http.Client
}

func NewProofOfHumanityVerifier(contractAddress, rpcURL string) *ProofOfHumanityVerifier {
	return &ProofOfHumanityVerifier{
		ContractAddress: contractAddress,
		RPCURL:          rpcURL,
		Client:          &http.Client{Timeout: 10 * time.Second},
	}
}

// IsRegistered fails closed until a real eth_call to the POH registry
// is configured; it must never report an unverified address as registered.
func (p *ProofOfHumanityVerifier) IsRegistered(address string) (bool, error) {
	if p.ContractAddress == "" || p.RPCURL == "" {
		return false, fmt.Errorf("proof of humanity verifier not configured")
	}
	return false, fmt.Errorf("proof of humanity eth_call not implemented; refusing to guess registration for %s", address)
}

// ================================
// CUSTOM BIOMETRIC VERIFICATION
// ================================

type BiometricEngine struct {
	FaceRecognitionAPI string
	LivenessAPI        string
	APIKey             string
	Client             *http.Client
}

func NewBiometricEngine(apiKey string) *BiometricEngine {
	return &BiometricEngine{
		FaceRecognitionAPI: "https://api.biometric-service.com/face/recognize",
		LivenessAPI:        "https://api.biometric-service.com/liveness/check",
		APIKey:             apiKey,
		Client:             &http.Client{Timeout: 30 * time.Second},
	}
}

type FaceRecognitionRequest struct {
	Image   string                 `json:"image"` // base64 encoded
	Options map[string]interface{} `json:"options"`
}

type FaceRecognitionResponse struct {
	FaceDetected bool    `json:"face_detected"`
	Quality      float64 `json:"quality"`
	FaceEncoding string  `json:"face_encoding"`
	Confidence   float64 `json:"confidence"`
}

type LivenessCheckRequest struct {
	Video  string `json:"video"` // base64 encoded
	Frames int    `json:"frames"`
}

type LivenessCheckResponse struct {
	IsLive     bool            `json:"is_live"`
	Confidence float64         `json:"confidence"`
	Checks     map[string]bool `json:"checks"`
	Score      float64         `json:"score"`
}

// Perform face recognition
func (b *BiometricEngine) RecognizeFace(imageBase64 string) (*FaceRecognitionResponse, error) {
	request := FaceRecognitionRequest{
		Image: imageBase64,
		Options: map[string]interface{}{
			"quality_threshold": 0.7,
			"detect_spoofing":   true,
		},
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %v", err)
	}

	req, err := http.NewRequest("POST", b.FaceRecognitionAPI, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+b.APIKey)

	resp, err := b.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	var result FaceRecognitionResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %v", err)
	}

	if !result.FaceDetected {
		return nil, fmt.Errorf("no face detected in image")
	}

	fmt.Printf("✅ Face recognized (quality: %.2f, confidence: %.2f)\n",
		result.Quality, result.Confidence)

	return &result, nil
}

// Check liveness (anti-spoofing)
func (b *BiometricEngine) CheckLiveness(videoBase64 string, frames int) (*LivenessCheckResponse, error) {
	request := LivenessCheckRequest{
		Video:  videoBase64,
		Frames: frames,
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %v", err)
	}

	req, err := http.NewRequest("POST", b.LivenessAPI, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+b.APIKey)

	resp, err := b.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	var result LivenessCheckResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %v", err)
	}

	if !result.IsLive {
		return nil, fmt.Errorf("liveness check failed (score: %.2f)", result.Score)
	}

	fmt.Printf("✅ Liveness verified (confidence: %.2f, score: %.2f)\n",
		result.Confidence, result.Score)

	return &result, nil
}

// Compare two face encodings
func (b *BiometricEngine) CompareFaces(encoding1, encoding2 string) (float64, error) {
	// Production: Use cosine similarity or Euclidean distance
	// between face encoding vectors

	// Simplified: hash comparison
	hash1 := sha256.Sum256([]byte(encoding1))
	hash2 := sha256.Sum256([]byte(encoding2))

	similarity := 0.0
	if hex.EncodeToString(hash1[:]) == hex.EncodeToString(hash2[:]) {
		similarity = 1.0
	}

	return similarity, nil
}
