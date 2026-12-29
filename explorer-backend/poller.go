package main

// Indexer poller: follows the node, indexes blocks+txs into the
// persistent store, and reconciles reorgs.
//
// Each sync: ask the node for its tip, compare the hash at
// min(indexed tip, node tip) — on mismatch walk down the node's chain
// to the common ancestor, roll the index back to it (persisted), then
// index forward block by block. A block is only indexed when header
// (nusa_getBlock) and detail (GET /explorer/block/{h}: txs +
// module_ops) agree on height/hash/prev_hash and the native tx count
// matches tx_count; anything else (RPC down, old node without the
// explorer endpoint, inconsistent node data) fails the sync without
// advancing the index — fail-closed, never partial/fake blocks.
// Consecutive failures back off exponentially (interval * 2^n,
// capped), so a dead node is not hammered and recovery is automatic.

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

var errReorgDuringSync = errors.New("chain reorganized during sync")

type indexer struct {
	rpc         *rpcClient
	store       *indexStore
	interval    time.Duration
	maxBackoff  time.Duration
	batch       int    // max blocks indexed per sync
	startHeight uint64 // first height to index on an empty store

	mu            sync.Mutex
	lastErr       string
	lastSuccessAt time.Time
	nodeTip       *Block
	reorgCount    int
	blocksDropped int
	failures      int
}

func newIndexer(rpc *rpcClient, store *indexStore, interval, maxBackoff time.Duration, batch int, startHeight uint64) *indexer {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if maxBackoff < interval {
		maxBackoff = 60 * time.Second
	}
	if batch <= 0 {
		batch = 500
	}
	return &indexer{rpc: rpc, store: store, interval: interval,
		maxBackoff: maxBackoff, batch: batch, startHeight: startHeight}
}

type indexerStatus struct {
	LastError     string
	LastSuccessAt time.Time
	NodeTip       *Block
	ReorgCount    int
	BlocksDropped int
	Failures      int
}

func (ix *indexer) status() indexerStatus {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	st := indexerStatus{LastError: ix.lastErr, LastSuccessAt: ix.lastSuccessAt,
		ReorgCount: ix.reorgCount, BlocksDropped: ix.blocksDropped, Failures: ix.failures}
	if ix.nodeTip != nil {
		tip := *ix.nodeTip
		st.NodeTip = &tip
	}
	return st
}

// backoffFor is the sleep after n consecutive failures (n>=1).
func (ix *indexer) backoffFor(failures int) time.Duration {
	d := ix.interval
	for i := 1; i < failures && d < ix.maxBackoff; i++ {
		d *= 2
	}
	if d > ix.maxBackoff {
		d = ix.maxBackoff
	}
	return d
}

// Run polls until ctx is cancelled. While catching up (progress made
// and still behind the node tip) it syncs again immediately.
func (ix *indexer) Run(ctx context.Context) {
	for {
		progress, err := ix.syncOnce(ctx)
		var sleep time.Duration
		ix.mu.Lock()
		if err != nil {
			if ctx.Err() != nil {
				ix.mu.Unlock()
				return
			}
			ix.failures++
			sleep = ix.backoffFor(ix.failures)
			log.Printf("explorer indexer: sync failed (%d consecutive): %v; retry in %s",
				ix.failures, err, sleep)
		} else {
			ix.failures = 0
			if progress && ix.behindLocked() {
				sleep = 0
			} else {
				sleep = ix.interval
			}
		}
		ix.mu.Unlock()
		if sleep == 0 {
			continue
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (ix *indexer) behindLocked() bool {
	if ix.nodeTip == nil {
		return false
	}
	tip, ok := ix.store.Tip()
	if !ok {
		return ix.nodeTip.Height >= ix.startHeight
	}
	return tip.Height < ix.nodeTip.Height
}

// syncOnce reconciles the index with the node tip once. It returns
// whether any block was indexed or rolled back.
func (ix *indexer) syncOnce(ctx context.Context) (bool, error) {
	progress, err := ix.syncOnceInner(ctx)
	ix.mu.Lock()
	if err != nil {
		if ctx.Err() == nil {
			ix.lastErr = err.Error()
		}
	} else {
		ix.lastErr = ""
		ix.lastSuccessAt = time.Now()
	}
	ix.mu.Unlock()
	return progress, err
}

func (ix *indexer) syncOnceInner(ctx context.Context) (bool, error) {
	progress := false
	// A reorg landing mid-sync restarts reconciliation from the new
	// tip instead of indexing onto a stale parent.
	for attempt := 0; attempt < 3; attempt++ {
		p, err := ix.syncAttempt(ctx)
		progress = progress || p
		if errors.Is(err, errReorgDuringSync) {
			continue
		}
		return progress, err
	}
	return progress, fmt.Errorf("%w: still unstable after 3 attempts", errReorgDuringSync)
}

func (ix *indexer) syncAttempt(ctx context.Context) (bool, error) {
	nodeTip, err := ix.rpc.latestBlockFresh(ctx)
	if err != nil {
		return false, err
	}
	if nodeTip == nil || nodeTip.Hash == "" {
		return false, fmt.Errorf("node returned no latest block")
	}
	ix.mu.Lock()
	tipCopy := *nodeTip
	ix.nodeTip = &tipCopy
	ix.mu.Unlock()

	progress := false
	if tip, ok := ix.store.Tip(); ok {
		// Reorg check at the highest height both sides have.
		check := tip.Height
		if nodeTip.Height < check {
			check = nodeTip.Height
		}
		ancestor, err := ix.commonAncestor(ctx, check)
		if err != nil {
			return progress, err
		}
		if ancestor < int64(tip.Height) {
			dropped, err := ix.store.RollbackTo(ancestor)
			if err != nil {
				return progress, fmt.Errorf("rollback to %d: %w", ancestor, err)
			}
			if dropped > 0 {
				progress = true
				ix.rpc.invalidateBlockCacheFrom(uint64(max64(ancestor+1, 0)))
				ix.mu.Lock()
				ix.reorgCount++
				ix.blocksDropped += dropped
				ix.mu.Unlock()
				log.Printf("explorer indexer: reorg: rolled back %d block(s) to height %d", dropped, ancestor)
			}
		}
	}

	next := ix.startHeight
	if tip, ok := ix.store.Tip(); ok {
		next = tip.Height + 1
	}
	for n := 0; next <= nodeTip.Height && n < ix.batch; n++ {
		block, err := ix.fetchBlock(ctx, next)
		if err != nil {
			return progress, err
		}
		if tip, ok := ix.store.Tip(); ok && block.PrevHash != tip.Hash {
			return progress, errReorgDuringSync
		}
		if err := ix.store.AppendBlock(block); err != nil {
			return progress, fmt.Errorf("index block %d: %w", next, err)
		}
		progress = true
		next++
	}
	return progress, nil
}

// commonAncestor returns the highest height <= check whose hash agrees
// between index and node, or firstHeight-1 (possibly -1) when the
// whole indexed chain was replaced.
func (ix *indexer) commonAncestor(ctx context.Context, check uint64) (int64, error) {
	stats := ix.store.Stats()
	for h := check; ; h-- {
		ours, ok := ix.store.Block(h)
		if !ok {
			return int64(h) - 1, nil // below first indexed height
		}
		theirs, err := ix.rpc.blockFresh(ctx, h)
		if err != nil {
			return 0, err
		}
		if theirs == nil {
			return 0, fmt.Errorf("node has no block at height %d below its tip", h)
		}
		if theirs.Height != h {
			return 0, fmt.Errorf("node block height mismatch: asked %d got %d", h, theirs.Height)
		}
		if theirs.Hash == ours.Hash {
			return int64(h), nil
		}
		if h == stats.FirstHeight || h == 0 {
			return int64(h) - 1, nil
		}
	}
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// fetchBlock gets header + tx detail and cross-validates them.
func (ix *indexer) fetchBlock(ctx context.Context, height uint64) (*IndexedBlock, error) {
	header, err := ix.rpc.blockFresh(ctx, height)
	if err != nil {
		return nil, err
	}
	if header == nil {
		return nil, fmt.Errorf("node has no block at height %d", height)
	}
	if header.Height != height || header.Hash == "" {
		return nil, fmt.Errorf("node block %d malformed (height=%d hash=%q)", height, header.Height, header.Hash)
	}
	detail, err := ix.rpc.explorerBlock(ctx, height)
	if err != nil {
		return nil, err
	}
	if detail.Height != height || detail.Hash != header.Hash || detail.PrevHash != header.PrevHash {
		return nil, fmt.Errorf("node block %d detail disagrees with header (detail hash %q prev %q, header hash %q prev %q)",
			height, detail.Hash, detail.PrevHash, header.Hash, header.PrevHash)
	}
	if uint64(len(detail.Txs)) != header.TxCount {
		return nil, fmt.Errorf("node block %d tx_count=%d but detail carries %d txs; refusing to index incomplete block",
			height, header.TxCount, len(detail.Txs))
	}
	block := &IndexedBlock{Block: *header, Txs: detail.Txs, ModuleOps: detail.ModuleOps}
	if block.Proposer == "" {
		block.Proposer = detail.Proposer
	}
	if block.StateRoot == "" {
		block.StateRoot = detail.StateRoot
		if block.StateRoot == "" {
			block.StateRoot = detail.ModuleStateHash
		}
	}
	if block.Txs == nil {
		block.Txs = []Tx{}
	}
	if block.ModuleOps == nil {
		block.ModuleOps = []ModuleOp{}
	}
	for i := range block.Txs {
		tx := &block.Txs[i]
		tx.Height = height
		tx.Ts = header.Ts
		if tx.Hash == "" || tx.From == "" || tx.To == "" {
			return nil, fmt.Errorf("node block %d contains tx with empty hash/from/to", height)
		}
		for _, amt := range []string{tx.Amount, tx.Fee} {
			v, ok := new(big.Int).SetString(amt, 10)
			if !ok || v.Sign() < 0 {
				return nil, fmt.Errorf("node block %d tx %s has invalid amount/fee %q", height, tx.Hash, amt)
			}
		}
	}
	return block, nil
}

// ---- node access that bypasses the proxy cache (reorg-safe) ----

func (c *rpcClient) latestBlockFresh(ctx context.Context) (*Block, error) {
	raw, err := c.callCtx(ctx, "nusa_getLatestBlock", []interface{}{})
	if err != nil || raw == nil {
		return nil, err
	}
	block, err := decodeObservedBlock(raw)
	if err != nil {
		return nil, fmt.Errorf("decode latest block: %w", err)
	}
	c.mu.Lock()
	c.tip = &block
	c.tipAt = time.Now()
	c.putCachedBlockLocked(&block)
	c.mu.Unlock()
	return &block, nil
}

func (c *rpcClient) blockFresh(ctx context.Context, height uint64) (*Block, error) {
	raw, err := c.callCtx(ctx, "nusa_getBlock", []interface{}{height})
	if err != nil || raw == nil {
		return nil, err
	}
	block, err := decodeObservedBlock(raw)
	if err != nil {
		return nil, fmt.Errorf("decode block %d: %w", height, err)
	}
	if block.Height != height {
		return nil, fmt.Errorf("node RPC returned a different block height")
	}
	c.mu.Lock()
	c.putCachedBlockLocked(&block)
	c.mu.Unlock()
	return &block, nil
}

func (c *rpcClient) invalidateBlockCacheFrom(height uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for h, elem := range c.blockCache {
		if h >= height {
			c.blockOrder.Remove(elem)
			delete(c.blockCache, h)
		}
	}
	if c.tip != nil && c.tip.Height >= height {
		c.tip = nil
	}
}

type explorerBlockDetail struct {
	Height          uint64     `json:"height"`
	Hash            string     `json:"hash"`
	PrevHash        string     `json:"prev_hash"`
	Timestamp       int64      `json:"timestamp"`
	Proposer        string     `json:"proposer"`
	StateRoot       string     `json:"state_root"`
	ModuleStateHash string     `json:"module_state_hash"`
	Txs             []Tx       `json:"txs"`
	ModuleOps       []ModuleOp `json:"module_ops"`
}

// explorerBlock fetches GET /explorer/block/{height} from the node.
// Any failure is an error (the indexer then refuses to advance).
func (c *rpcClient) explorerBlock(ctx context.Context, height uint64) (*explorerBlockDetail, error) {
	path := fmt.Sprintf("/explorer/block/%d", height)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, fmt.Errorf("building node explorer request failed")
	}
	req.Header.Set("Accept-Encoding", "identity")
	if c.apiKey != "" {
		req.Header.Set("x-api-key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.transportError("node unreachable", err)
	}
	defer resp.Body.Close()
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return nil, fmt.Errorf("node explorer response encoding unsupported")
	}
	if resp.ContentLength > 4<<20 {
		return nil, fmt.Errorf("node explorer block %d response too large", height)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 4<<20 {
		return nil, fmt.Errorf("node explorer block %d response too large", height)
	}
	if resp.StatusCode != http.StatusOK {
		var nodeErr struct {
			Error string `json:"error"`
		}
		if jsonv2.Unmarshal(body, &nodeErr) == nil && nodeErr.Error != "" {
			return nil, fmt.Errorf("node GET %s: HTTP %d: %s", path, resp.StatusCode, nodeErr.Error)
		}
		return nil, fmt.Errorf("node GET %s: HTTP %d (explorer endpoint missing — node may predate phase 5)", path, resp.StatusCode)
	}
	// Reuse the required canonical height/hash check for the detail response
	// before typed decoding; no case-insensitive override or implicit zero.
	header, err := decodeObservedBlock(body)
	if err != nil || header.Height != height {
		return nil, fmt.Errorf("node explorer block %d identity mismatch", height)
	}
	var detail explorerBlockDetail
	if err := jsonv2.Unmarshal(body, &detail); err != nil {
		return nil, fmt.Errorf("decode node explorer block %d: %w", height, err)
	}
	return &detail, nil
}
