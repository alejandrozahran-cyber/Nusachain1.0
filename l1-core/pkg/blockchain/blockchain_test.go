package blockchain

import "testing"

func TestAddBlockChecksPrevHash(t *testing.T) {
	bc := NewBlockchain()
	if bc.GetBalance("genesis") != 0 {
		t.Fatal("invented genesis balance present")
	}
	tip := bc.GetLatestBlock()
	b := NewBlock(tip.Index+1, nil, "wrong-prev", "val", 0)
	b.Hash = "h1"
	if err := bc.AddBlock(b); err == nil {
		t.Fatal("block with wrong prev hash accepted")
	}
	b.PrevHash = tip.Hash
	if err := bc.AddBlock(b); err != nil {
		t.Fatalf("valid mirrored block rejected: %v", err)
	}
}
