package blockchain

import (
	"errors"
	"sync"
)

var (
	ErrInvalidBlock = errors.New("invalid block")
)

type Blockchain struct {
	Blocks   []*Block
	Balances map[string]float64
	mu       sync.RWMutex
}

func NewBlockchain() *Blockchain {
	bc := &Blockchain{
		Blocks:   make([]*Block, 0),
		Balances: make(map[string]float64),
	}
	bc.Blocks = append(bc.Blocks, CreateGenesisBlock())
	// No invented genesis balance: balances mirror Rust events only.
	return bc
}

func (bc *Blockchain) GetLatestBlock() *Block {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	if len(bc.Blocks) == 0 {
		return nil
	}
	return bc.Blocks[len(bc.Blocks)-1]
}

func (bc *Blockchain) GetHeight() uint64 {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	return uint64(len(bc.Blocks))
}

func (bc *Blockchain) GetBalance(address string) float64 {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	return bc.Balances[address]
}

func (bc *Blockchain) IsValid() bool {
	return len(bc.Blocks) > 0
}

func (bc *Blockchain) GetAllBlocks() []*Block {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	blocks := make([]*Block, len(bc.Blocks))
	copy(blocks, bc.Blocks)
	return blocks
}

// AddBlock appends a block mirrored from the Rust core, checking the
// previous-hash link against the current tip when both are known.
func (bc *Blockchain) AddBlock(b *Block) error {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if b == nil {
		return ErrInvalidBlock
	}
	if len(bc.Blocks) > 0 {
		tip := bc.Blocks[len(bc.Blocks)-1]
		if b.PrevHash != "" && tip.Hash != "" && b.Index == tip.Index+1 && b.PrevHash != tip.Hash {
			return ErrInvalidBlock
		}
		if b.Index <= tip.Index && len(bc.Blocks) > 1 {
			return ErrInvalidBlock
		}
	}
	bc.Blocks = append(bc.Blocks, b)
	return nil
}
