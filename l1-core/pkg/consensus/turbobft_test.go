package consensus

import "testing"

func TestValidateBlockCountsOnlyRecordedVotes(t *testing.T) {
	tb := NewTurboBFT()
	for _, a := range []string{"val-a", "val-b", "val-c"} {
		tb.Validators = append(tb.Validators, &Validator{Address: a, IsActive: true, PVCScore: 1, Reputation: 1})
	}
	ok, _ := tb.ValidateBlock("block-1")
	if ok {
		t.Fatal("block validated with zero recorded votes")
	}
	for _, a := range []string{"val-a", "val-b", "val-c"} {
		tb.RecordVote("pre-vote", "block-1", a)
		tb.RecordVote("pre-commit", "block-1", a)
	}
	ok, _ = tb.ValidateBlock("block-1")
	if !ok {
		t.Fatal("block with full recorded votes should validate")
	}
	if tb.GetMetrics().ValidatorUptime != 100 {
		t.Fatal("metrics must reflect actual active validators")
	}
}
