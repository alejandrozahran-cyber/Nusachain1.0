package state

import (
	"bytes"
	"testing"
)

func TestCompressStateMeasuresRealGzip(t *testing.T) {
	sp := NewStatePruner(FullNode)
	sp.SetState("k", bytes.Repeat([]byte("a"), 10000), 1)
	if saved := sp.CompressState(); saved == 0 {
		t.Fatal("compressible state should report measured saving")
	}
	sp2 := NewStatePruner(FullNode)
	if saved := sp2.CompressState(); saved != 0 {
		t.Fatal("empty state must not invent savings")
	}
}
