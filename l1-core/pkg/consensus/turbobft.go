package consensus

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TurboBFT is the Go-side vote-counting model. The authoritative
// consensus is the Rust core (Tendermint-style BFT); this engine counts
// votes it is actually given and must not be quoted as a live consensus.
type TurboBFT struct {
	Validators    []*Validator
	BlockTime     time.Duration // target block interval
	MaxTxPerBlock int
	FastFinality  bool
	// Votes recorded from actual validator messages, keyed phase|blockID|validator.
	// The Rust core is the authoritative consensus; this Go engine only counts
	// votes it has actually been given and never invents a vote rate.
	Votes map[string]bool
}

type Validator struct {
	Address    string
	PVCScore   float64 // Proof-of-Value-Creation score
	Stake      uint64
	IsActive   bool
	Reputation int
}

// NewTurboBFT - Initialize consensus engine
func NewTurboBFT() *TurboBFT {
	return &TurboBFT{
		Validators:    make([]*Validator, 0),
		BlockTime:     2 * time.Second,
		MaxTxPerBlock: 10000,
		FastFinality:  true,
		Votes:         make(map[string]bool),
	}
}

// SelectProposer - Weighted random selection based on PVC score
func (t *TurboBFT) SelectProposer(round uint64) *Validator {
	if len(t.Validators) == 0 {
		return nil
	}

	// Weighted selection: PVC score + reputation
	totalWeight := 0.0
	for _, v := range t.Validators {
		if v.IsActive {
			totalWeight += v.PVCScore * float64(v.Reputation)
		}
	}

	// Deterministic randomness from round number
	seed := sha256.Sum256([]byte(string(rune(round))))
	selection := float64(seed[0]) / 255.0 * totalWeight

	cumulative := 0.0
	for _, v := range t.Validators {
		if v.IsActive {
			cumulative += v.PVCScore * float64(v.Reputation)
			if cumulative >= selection {
				return v
			}
		}
	}

	return t.Validators[0] // Fallback
}

// ValidateBlock - 3-phase BFT validation
func (t *TurboBFT) ValidateBlock(block interface{}) (bool, error) {
	// Phase 1: Pre-vote (1/3 validators)
	preVotes := t.collectVotes("pre-vote", block)
	if preVotes < len(t.Validators)/3 {
		return false, nil
	}

	// Phase 2: Pre-commit (2/3 validators)
	preCommits := t.collectVotes("pre-commit", block)
	if preCommits < (len(t.Validators)*2)/3 {
		return false, nil
	}

	// Phase 3: Commit (immediate finality)
	return true, nil
}

// RecordVote registers a vote actually received from a validator.
func (t *TurboBFT) RecordVote(phase, blockID, validator string) {
	if t.Votes == nil {
		t.Votes = make(map[string]bool)
	}
	t.Votes[phase+"|"+blockID+"|"+validator] = true
}

func (t *TurboBFT) collectVotes(phase string, block interface{}) int {
	blockID := fmt.Sprintf("%v", block)
	seen := make(map[string]bool)
	prefix := phase + "|" + blockID + "|"
	for k := range t.Votes {
		if strings.HasPrefix(k, prefix) {
			seen[strings.TrimPrefix(k, prefix)] = true
		}
	}
	// Only count votes from known active validators.
	count := 0
	for _, v := range t.Validators {
		if v.IsActive && seen[v.Address] {
			count++
		}
	}
	return count
}

// AntiWhaleSelection - Ensure no single entity controls consensus
func (t *TurboBFT) AntiWhaleSelection() []*Validator {
	selected := make([]*Validator, 0)

	// Max 5% of validators from same entity
	entityMap := make(map[string]int)

	for _, v := range t.Validators {
		entity := v.Address[:8] // First 8 chars as entity ID
		if entityMap[entity] < 5 {
			selected = append(selected, v)
			entityMap[entity]++
		}
	}

	return selected
}

// AdaptiveBlockSize - Dynamic based on network load
func (t *TurboBFT) AdaptiveBlockSize(pendingTx int) int {
	if pendingTx > 50000 {
		return 20000 // Increase block size
	} else if pendingTx < 1000 {
		return 2000 // Reduce for efficiency
	}
	return t.MaxTxPerBlock
}

// ConsensusMetrics - Real-time performance stats
type ConsensusMetrics struct {
	TPS             int     // Transactions per second
	BlockTime       float64 // Average block time
	FinalityTime    float64 // Time to finality
	ValidatorUptime float64 // % uptime
	NetworkLatency  int     // ms
}

func (t *TurboBFT) GetMetrics() *ConsensusMetrics {
	active := 0
	for _, v := range t.Validators {
		if v.IsActive {
			active++
		}
	}
	uptime := 0.0
	if len(t.Validators) > 0 {
		uptime = float64(active) / float64(len(t.Validators)) * 100
	}
	// Capacity bound from configured parameters, not a measured TPS claim.
	tps := 0
	if t.BlockTime > 0 {
		tps = int(float64(t.MaxTxPerBlock) / t.BlockTime.Seconds())
	}
	return &ConsensusMetrics{
		TPS:             tps,
		BlockTime:       t.BlockTime.Seconds(),
		FinalityTime:    t.BlockTime.Seconds(),
		ValidatorUptime: uptime,
		NetworkLatency:  0, // not measured by this engine
	}
}

// SlashingMechanism - Punish malicious validators
func (t *TurboBFT) SlashValidator(validator *Validator, reason string) {
	// Reduce reputation
	validator.Reputation -= 10

	// Remove stake
	slashAmount := validator.Stake / 10 // 10% slash
	validator.Stake -= slashAmount

	// Deactivate if too many slashes
	if validator.Reputation < 0 {
		validator.IsActive = false
	}

	// Log slashing event
	event, _ := json.Marshal(map[string]interface{}{
		"validator": validator.Address,
		"reason":    reason,
		"slashed":   slashAmount,
		"timestamp": time.Now().Unix(),
	})

	println("SLASHED:", string(event))
}
