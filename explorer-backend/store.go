package main

// Persistent explorer index store.
//
// Dependency-light by design: one append-only JSONL log
// (<dir>/index.jsonl), stdlib only, no SQLite driver / external module.
// Records are either a full indexed block (header + native txs +
// module ops) or a rollback marker (reorg: keep blocks up to and
// including to_height; to_height=-1 keeps nothing). Every append is
// fsynced before the in-memory index is mutated, so a crash replays to
// exactly the state that was acknowledged. A torn final line (crash
// mid-write) is truncated on open; corruption anywhere else, a height
// gap, a broken parent-hash chain, or a duplicate tx hash fails the
// open (fail-closed: the backend refuses to serve a suspect index
// rather than silently proxying or faking data).
//
// On open, if the log carries many superseded records (reorgs), it is
// compacted to just the live chain via write-temp + rename + dir fsync.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

type ModuleOp struct {
	OpID    string `json:"op_id"`
	Path    string `json:"path"`
	Signer  string `json:"signer"`
	Success *bool  `json:"success"`
}

// IndexedBlock is one block as persisted in the index: header fields
// (flattened, same names the frontend already consumes) plus its txs.
type IndexedBlock struct {
	Block
	Txs       []Tx       `json:"txs"`
	ModuleOps []ModuleOp `json:"module_ops"`
}

type storeRecord struct {
	Type     string        `json:"type"` // "block" | "rollback"
	Block    *IndexedBlock `json:"block,omitempty"`
	ToHeight int64         `json:"to_height,omitempty"`
}

type indexStore struct {
	mu     sync.RWMutex
	dir    string
	path   string
	file   *os.File
	blocks map[uint64]*IndexedBlock
	// firstHeight/tipHeight valid only when len(blocks) > 0.
	firstHeight uint64
	tipHeight   uint64
	txByHash    map[string]*Tx
	addrTxs     map[string][]string // address -> tx hashes, chain order
	addrOps     map[string][]addrOpRef
}

type addrOpRef struct {
	Height uint64
	Op     ModuleOp
}

func openIndexStore(dir string) (*indexStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create index dir: %w", err)
	}
	s := &indexStore{
		dir:      dir,
		path:     filepath.Join(dir, "index.jsonl"),
		blocks:   make(map[uint64]*IndexedBlock),
		txByHash: make(map[string]*Tx),
		addrTxs:  make(map[string][]string),
		addrOps:  make(map[string][]addrOpRef),
	}
	records, tornAt, err := s.replay()
	if err != nil {
		return nil, err
	}
	if tornAt >= 0 {
		if err := os.Truncate(s.path, tornAt); err != nil {
			return nil, fmt.Errorf("truncate torn index tail: %w", err)
		}
	}
	s.rebuildSecondaryLocked()
	// Compact when the log is mostly superseded (reorg) records.
	if records > 2*len(s.blocks)+100 {
		if err := s.compactLocked(); err != nil {
			return nil, fmt.Errorf("compact index: %w", err)
		}
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open index log: %w", err)
	}
	s.file = f
	return s, nil
}

// replay reads the log into s.blocks. Returns record count and, if the
// final line is torn (invalid JSON with no trailing newline), the byte
// offset to truncate to (-1 when intact).
func (s *indexStore) replay() (int, int64, error) {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return 0, -1, nil
	}
	if err != nil {
		return 0, -1, fmt.Errorf("read index log: %w", err)
	}
	records := 0
	offset := int64(0)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		lineStart := offset
		offset += int64(len(line)) + 1 // + newline
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var rec storeRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			// Torn tail: invalid JSON on the last line and the file
			// does not end with a newline -> crash mid-append.
			if offset > int64(len(raw)) {
				return records, lineStart, nil
			}
			return records, -1, fmt.Errorf("index log corrupt at byte %d: %w", lineStart, err)
		}
		if err := s.applyRecordLocked(&rec); err != nil {
			return records, -1, fmt.Errorf("index log record %d: %w", records, err)
		}
		records++
	}
	if err := scanner.Err(); err != nil {
		return records, -1, fmt.Errorf("scan index log: %w", err)
	}
	return records, -1, nil
}

// applyRecordLocked validates and applies one record to s.blocks only
// (secondary indexes are rebuilt afterwards / maintained by callers).
func (s *indexStore) applyRecordLocked(rec *storeRecord) error {
	switch rec.Type {
	case "block":
		if rec.Block == nil {
			return fmt.Errorf("block record without block")
		}
		return s.insertBlockLocked(rec.Block)
	case "rollback":
		s.truncateLocked(rec.ToHeight)
		return nil
	default:
		return fmt.Errorf("unknown record type %q", rec.Type)
	}
}

func (s *indexStore) insertBlockLocked(b *IndexedBlock) error {
	if b.Hash == "" {
		return fmt.Errorf("block %d has empty hash", b.Height)
	}
	if len(s.blocks) == 0 {
		s.firstHeight = b.Height
	} else {
		tip := s.blocks[s.tipHeight]
		if b.Height != s.tipHeight+1 {
			return fmt.Errorf("block height %d does not extend tip %d", b.Height, s.tipHeight)
		}
		if b.PrevHash != tip.Hash {
			return fmt.Errorf("block %d prev_hash %q != tip hash %q", b.Height, b.PrevHash, tip.Hash)
		}
	}
	if b.Txs == nil {
		b.Txs = []Tx{}
	}
	if b.ModuleOps == nil {
		b.ModuleOps = []ModuleOp{}
	}
	s.blocks[b.Height] = b
	s.tipHeight = b.Height
	return nil
}

// truncateLocked drops every block above toHeight (-1 = all).
func (s *indexStore) truncateLocked(toHeight int64) {
	if len(s.blocks) == 0 {
		return
	}
	if toHeight < 0 || uint64(toHeight) < s.firstHeight {
		s.blocks = make(map[uint64]*IndexedBlock)
		return
	}
	for h := s.tipHeight; h > uint64(toHeight); h-- {
		delete(s.blocks, h)
		if h == 0 {
			break
		}
	}
	s.tipHeight = uint64(toHeight)
}

func (s *indexStore) rebuildSecondaryLocked() {
	s.txByHash = make(map[string]*Tx)
	s.addrTxs = make(map[string][]string)
	s.addrOps = make(map[string][]addrOpRef)
	if len(s.blocks) == 0 {
		return
	}
	for h := s.firstHeight; h <= s.tipHeight; h++ {
		b := s.blocks[h]
		if b == nil {
			continue
		}
		s.indexSecondaryLocked(b)
		if h == s.tipHeight {
			break
		}
	}
}

func (s *indexStore) indexSecondaryLocked(b *IndexedBlock) {
	for i := range b.Txs {
		tx := &b.Txs[i]
		s.txByHash[tx.Hash] = tx
		s.addrTxs[tx.From] = append(s.addrTxs[tx.From], tx.Hash)
		if tx.To != tx.From {
			s.addrTxs[tx.To] = append(s.addrTxs[tx.To], tx.Hash)
		}
	}
	for _, op := range b.ModuleOps {
		if op.Signer != "" {
			s.addrOps[op.Signer] = append(s.addrOps[op.Signer], addrOpRef{Height: b.Height, Op: op})
		}
	}
}

func (s *indexStore) appendRecordLocked(rec *storeRecord) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := s.file.Write(line); err != nil {
		return fmt.Errorf("append index record: %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("fsync index log: %w", err)
	}
	return nil
}

// AppendBlock persists then indexes one block extending the tip.
// Duplicate tx hashes (against the index or within the block) are
// rejected before anything is written.
func (s *indexStore) AppendBlock(b *IndexedBlock) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool, len(b.Txs))
	for _, tx := range b.Txs {
		if tx.Hash == "" {
			return fmt.Errorf("block %d contains tx with empty hash", b.Height)
		}
		if seen[tx.Hash] {
			return fmt.Errorf("block %d contains duplicate tx %s", b.Height, tx.Hash)
		}
		seen[tx.Hash] = true
		if existing, ok := s.txByHash[tx.Hash]; ok {
			return fmt.Errorf("tx %s already indexed at height %d", tx.Hash, existing.Height)
		}
	}
	// Validate chain linkage before persisting (insertBlockLocked
	// re-checks after the write; it cannot fail if this passes).
	if len(s.blocks) > 0 {
		tip := s.blocks[s.tipHeight]
		if b.Height != s.tipHeight+1 || b.PrevHash != tip.Hash {
			return fmt.Errorf("block %d (prev %q) does not extend tip %d (%q)",
				b.Height, b.PrevHash, s.tipHeight, tip.Hash)
		}
	}
	if err := s.appendRecordLocked(&storeRecord{Type: "block", Block: b}); err != nil {
		return err
	}
	if err := s.insertBlockLocked(b); err != nil {
		return err // unreachable after pre-validation; log replays same way
	}
	s.indexSecondaryLocked(b)
	return nil
}

// RollbackTo persists a rollback marker then drops blocks above
// toHeight (-1 = all). Returns how many blocks were dropped.
func (s *indexStore) RollbackTo(toHeight int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.blocks) == 0 {
		return 0, nil
	}
	dropped := 0
	if toHeight < 0 || uint64(toHeight) < s.firstHeight {
		dropped = len(s.blocks)
	} else if uint64(toHeight) < s.tipHeight {
		dropped = int(s.tipHeight - uint64(toHeight))
	}
	if dropped == 0 {
		return 0, nil
	}
	if err := s.appendRecordLocked(&storeRecord{Type: "rollback", ToHeight: toHeight}); err != nil {
		return 0, err
	}
	s.truncateLocked(toHeight)
	s.rebuildSecondaryLocked()
	return dropped, nil
}

func (s *indexStore) compactLocked() error {
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if len(s.blocks) > 0 {
		for h := s.firstHeight; h <= s.tipHeight; h++ {
			line, err := json.Marshal(storeRecord{Type: "block", Block: s.blocks[h]})
			if err != nil {
				f.Close()
				return err
			}
			if _, err := w.Write(append(line, '\n')); err != nil {
				f.Close()
				return err
			}
			if h == s.tipHeight {
				break
			}
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *indexStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// ---- read API (copies out; callers never alias store internals) ----

func copyBlock(b *IndexedBlock) *IndexedBlock {
	if b == nil {
		return nil
	}
	out := *b
	out.Txs = append([]Tx{}, b.Txs...)
	out.ModuleOps = append([]ModuleOp{}, b.ModuleOps...)
	return &out
}

func (s *indexStore) Tip() (*IndexedBlock, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.blocks) == 0 {
		return nil, false
	}
	return copyBlock(s.blocks[s.tipHeight]), true
}

func (s *indexStore) Block(height uint64) (*IndexedBlock, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.blocks[height]
	return copyBlock(b), ok
}

// Blocks returns up to limit headers, newest first.
func (s *indexStore) Blocks(limit int) []Block {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Block{}
	if len(s.blocks) == 0 {
		return out
	}
	for h := s.tipHeight; len(out) < limit; h-- {
		if b := s.blocks[h]; b != nil {
			out = append(out, b.Block)
		}
		if h == s.firstHeight || h == 0 {
			break
		}
	}
	return out
}

func (s *indexStore) Tx(hash string) (*Tx, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, ok := s.txByHash[hash]
	if !ok {
		return nil, false
	}
	out := *tx
	return &out, true
}

// AddressTxs returns the address's native txs, newest first.
func (s *indexStore) AddressTxs(addr string, limit int) []Tx {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hashes := s.addrTxs[addr]
	out := []Tx{}
	for i := len(hashes) - 1; i >= 0 && len(out) < limit; i-- {
		if tx := s.txByHash[hashes[i]]; tx != nil {
			out = append(out, *tx)
		}
	}
	return out
}

type historyItem struct {
	Height       uint64 `json:"height"`
	Kind         string `json:"kind"` // "tx" | "module_op"
	Hash         string `json:"hash,omitempty"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	Counterparty string `json:"counterparty,omitempty"`
	Amount       string `json:"amount,omitempty"`
	Fee          string `json:"fee,omitempty"`
	Direction    string `json:"direction"`
	Status       string `json:"status,omitempty"`
	Path         string `json:"path,omitempty"`
	Success      *bool  `json:"success,omitempty"`
	Ts           int64  `json:"ts,omitempty"`
}

// AddressHistory merges native txs and signed module ops, newest first
// (same item shape the node's /explorer/address history returns, plus
// from/to/fee/ts the frontend may use).
func (s *indexStore) AddressHistory(addr string, limit int) []historyItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := []historyItem{}
	for _, hash := range s.addrTxs[addr] {
		tx := s.txByHash[hash]
		if tx == nil {
			continue
		}
		dir, counterparty := "in", tx.From
		if tx.From == addr && tx.To == addr {
			dir, counterparty = "self", addr
		} else if tx.From == addr {
			dir, counterparty = "out", tx.To
		}
		items = append(items, historyItem{
			Height: tx.Height, Kind: "tx", Hash: tx.Hash, From: tx.From, To: tx.To,
			Counterparty: counterparty, Amount: tx.Amount, Fee: tx.Fee,
			Direction: dir, Status: tx.Status, Ts: tx.Ts,
		})
	}
	for _, ref := range s.addrOps[addr] {
		items = append(items, historyItem{
			Height: ref.Height, Kind: "module_op", Hash: ref.Op.OpID,
			Direction: "self", Path: ref.Op.Path, Success: ref.Op.Success,
		})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Height > items[j].Height })
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

func (s *indexStore) AddressTxCount(addr string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.addrTxs[addr])
}

type indexStats struct {
	Indexed       bool
	FirstHeight   uint64
	TipHeight     uint64
	TipHash       string
	TipTs         int64
	BlockCount    int
	TxCount       int
	ModuleOpCount int
	AddressCount  int
	TotalFees     string // decimal string, base units
}

func (s *indexStore) Stats() indexStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := indexStats{BlockCount: len(s.blocks), TxCount: len(s.txByHash), TotalFees: "0"}
	if len(s.blocks) == 0 {
		return st
	}
	st.Indexed = true
	st.FirstHeight = s.firstHeight
	st.TipHeight = s.tipHeight
	tip := s.blocks[s.tipHeight]
	st.TipHash, st.TipTs = tip.Hash, tip.Ts
	fees := new(big.Int)
	addrs := make(map[string]bool)
	for _, b := range s.blocks {
		st.ModuleOpCount += len(b.ModuleOps)
		for _, tx := range b.Txs {
			if f, ok := new(big.Int).SetString(tx.Fee, 10); ok {
				fees.Add(fees, f)
			}
			addrs[tx.From] = true
			addrs[tx.To] = true
		}
		for _, op := range b.ModuleOps {
			if op.Signer != "" {
				addrs[op.Signer] = true
			}
		}
	}
	st.AddressCount = len(addrs)
	st.TotalFees = fees.String()
	return st
}
