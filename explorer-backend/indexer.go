// ZaraX explorer backend (phase 4; tx/address history phase 5).
//
// Design (batch 10): a real indexer. A poller (poller.go) follows the
// node RPC, validates header vs tx detail, and appends blocks/txs to a
// persistent append-only JSONL store (store.go) with reorg rollback to
// the common ancestor. Block/tx/address-history/stats endpoints are
// served from that index, so they keep working (labelled stale) while
// the node is down and survive backend restarts. Balance/sequence and
// supply/UBI/validators/token endpoints remain live node proxies —
// current account state is not derivable from the block index alone.
// Setting EXPLORER_INDEX_ENABLED=false restores the previous stateless
// RPC-proxy behaviour (small in-memory LRU cache) for every endpoint.
//
//	GET /health                      -> {"status":"ok", ...}
//	GET /api/status                  -> tip height/hash + node RPC origin
//	GET /api/blocks?limit=N          -> latest N blocks (default 20, max 100)
//	GET /api/blocks/{height}         -> one block (404 if beyond tip)
//	GET /api/blocks/{height}/txs     -> block detail incl. txs + module ops
//	GET /api/tx/{hash}               -> one tx (404 if unknown)
//	GET /api/address/{addr}          -> balance + sequence for a nusa1... address
//	GET /api/address/{addr}/history  -> balance + tx/module-op history (from index)
//	GET /api/address/{addr}/txs      -> native txs for address (from index)
//	GET /api/stats                   -> index stats + poller health
//
// In proxy mode the two history endpoints proxy the node's HTTP
// explorer endpoints and pass their JSON through. In indexed mode the
// poller itself consumes GET /explorer/block/{height}; against an
// older node without that route indexing refuses to advance
// (fail-closed) and /api/status + /api/stats report the error instead
// of serving partial or fake data.
//
// Config (env):
//
//	EXPLORER_RPC_URL   node JSON-RPC base (default http://127.0.0.1:8545)
//	EXPLORER_LISTEN    listen address     (default 127.0.0.1:8090)
//	EXPLORER_STATIC_DIR  optional: also serve the static frontend from
//	                   this directory at / (same-origin mode)
//	EXPLORER_INDEX_ENABLED  default true; false = stateless proxy mode
//	EXPLORER_INDEX_DIR  index store dir (default ./explorer-index-data)
//	EXPLORER_INDEX_START_HEIGHT  first height on an empty store (default 0)
//	EXPLORER_POLL_INTERVAL  node poll interval (default 2s, Go duration)
//	EXPLORER_POLL_MAX_BACKOFF  failure backoff cap (default 60s)
//	EXPLORER_INDEX_BATCH  max blocks indexed per poll (default 500)
//	RPC_API_KEY         optional node API key, forwarded to the node
//	DATABASE_URL       accepted for compatibility but NOT used (the
//	                   index is a local JSONL store, not Postgres);
//	                   a warning is logged if it is set.
//
// Stdlib only — no external modules, so `go build` works offline.
// Blocks below the tip are immutable, so they are cached (bounded);
// the tip itself is cached for 1s to absorb frontend polls.
package main

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultMaxBlockCache = 10000

type Block struct {
	Height    uint64 `json:"height"`
	Hash      string `json:"hash"`
	PrevHash  string `json:"prev_hash"`
	Ts        int64  `json:"ts"`
	TxCount   uint64 `json:"tx_count"`
	Proposer  string `json:"proposer,omitempty"`
	StateRoot string `json:"state_root,omitempty"`
}

type Tx struct {
	Hash     string `json:"hash"`
	Height   uint64 `json:"height"`
	From     string `json:"from"`
	To       string `json:"to"`
	Amount   string `json:"amount"`
	Fee      string `json:"fee"`
	Sequence uint64 `json:"sequence"`
	Status   string `json:"status"`
	Ts       int64  `json:"ts"`
}

type cachedBlockEntry struct {
	height uint64
	block  *Block
}

type rpcClient struct {
	base   string
	apiKey string
	http   *http.Client

	mu            sync.Mutex
	blockCache    map[uint64]*list.Element
	blockOrder    *list.List
	maxBlockCache int
	tip           *Block
	tipAt         time.Time
}

// diagnosticOrigin intentionally excludes credentials, URL paths, queries,
// and fragments. Reverse-proxy path prefixes can themselves contain tokens.
// The full configured base remains private to the outbound HTTP client.
func (c *rpcClient) diagnosticOrigin() string {
	u, err := url.Parse(c.base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Opaque != "" {
		return "configured node"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

// Preserve safe failure classes, not net/http's URL-bearing error text.
func (c *rpcClient) transportError(label string, err error) error {
	origin := c.diagnosticOrigin()
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s at %s: %w", label, origin, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s at %s: %w", label, origin, context.DeadlineExceeded)
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("%s at %s: timeout", label, origin)
	}
	return fmt.Errorf("%s at %s", label, origin)
}

func newRPCClient(base, apiKey string) *rpcClient {
	// The scoped node credential must not be routed via an inherited proxy.
	// Clone so we do not mutate the process-wide transport or TLS settings.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &rpcClient{
		base:   strings.TrimRight(base, "/"),
		apiKey: apiKey,
		http: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			// The configured RPC origin is the credential and data trust
			// boundary. Never forward custom API keys or accept node
			// observations from a redirected destination.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		blockCache:    make(map[uint64]*list.Element),
		blockOrder:    list.New(),
		maxBlockCache: defaultMaxBlockCache,
	}
}

func (c *rpcClient) putCachedBlockLocked(block *Block) {
	if block == nil || c.maxBlockCache <= 0 {
		return
	}
	if elem, ok := c.blockCache[block.Height]; ok {
		elem.Value.(*cachedBlockEntry).block = block
		c.blockOrder.MoveToFront(elem)
		return
	}
	elem := c.blockOrder.PushFront(&cachedBlockEntry{height: block.Height, block: block})
	c.blockCache[block.Height] = elem
	for c.blockOrder.Len() > c.maxBlockCache {
		oldest := c.blockOrder.Back()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*cachedBlockEntry)
		delete(c.blockCache, entry.height)
		c.blockOrder.Remove(oldest)
	}
}

type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *rpcClient) call(method string, params interface{}) (json.RawMessage, error) {
	return c.callCtx(context.Background(), method, params)
}

// callCtx performs one JSON-RPC request against the node bound to ctx. A null
// result is returned as (nil, nil) so callers can map it to 404.
func (c *rpcClient) callCtx(ctx context.Context, method string, params interface{}) (json.RawMessage, error) {
	payload, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "method": method, "params": params, "id": 1,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("building node RPC request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if c.apiKey != "" {
		req.Header.Set("x-api-key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.transportError("node RPC unreachable", err)
	}
	defer resp.Body.Close()
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return nil, fmt.Errorf("node RPC response encoding unsupported")
	}
	if resp.ContentLength > 4<<20 {
		return nil, fmt.Errorf("node RPC response too large")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 4<<20 {
		return nil, fmt.Errorf("node RPC response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node RPC returned HTTP %d", resp.StatusCode)
	}
	var decoded rpcResponse
	if err := jsonv2.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("node RPC returned non-JSON (HTTP %d)", resp.StatusCode)
	}
	if decoded.Version != "2.0" || string(decoded.ID) != "1" {
		return nil, fmt.Errorf("node RPC response identity mismatch")
	}
	if decoded.Error != nil {
		return nil, fmt.Errorf("%s: %s", method, decoded.Error.Message)
	}
	if len(decoded.Result) == 0 {
		return nil, fmt.Errorf("node RPC response missing result")
	}
	if string(decoded.Result) == "null" {
		return nil, nil
	}
	return decoded.Result, nil
}

func decodeObservedBlock(raw json.RawMessage) (Block, error) {
	var block Block
	var fields map[string]json.RawMessage
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		return block, err
	}
	if len(fields["height"]) == 0 || string(fields["height"]) == "null" {
		return block, fmt.Errorf("node RPC block is missing its height")
	}
	if err := jsonv2.Unmarshal(raw, &block); err != nil {
		return block, err
	}
	if block.Hash == "" {
		return block, fmt.Errorf("node RPC block is missing its hash")
	}
	return block, nil
}

func (c *rpcClient) latestBlock(ctx context.Context) (*Block, error) {
	c.mu.Lock()
	if c.tip != nil && time.Since(c.tipAt) < time.Second {
		tip := c.tip
		c.mu.Unlock()
		return tip, nil
	}
	c.mu.Unlock()

	raw, err := c.callCtx(ctx, "nusa_getLatestBlock", []interface{}{})
	if err != nil || raw == nil {
		return nil, err
	}
	block, err := decodeObservedBlock(raw)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.tip = &block
	c.tipAt = time.Now()
	c.putCachedBlockLocked(&block)
	c.mu.Unlock()
	return &block, nil
}

func (c *rpcClient) block(ctx context.Context, height uint64) (*Block, error) {
	c.mu.Lock()
	if elem, ok := c.blockCache[height]; ok {
		c.blockOrder.MoveToFront(elem)
		cached := elem.Value.(*cachedBlockEntry).block
		c.mu.Unlock()
		return cached, nil
	}
	c.mu.Unlock()

	raw, err := c.callCtx(ctx, "nusa_getBlock", []interface{}{height})
	if err != nil || raw == nil {
		return nil, err
	}
	block, err := decodeObservedBlock(raw)
	if err != nil {
		return nil, err
	}
	if block.Height != height {
		return nil, fmt.Errorf("node RPC returned a different block height")
	}
	c.mu.Lock()
	c.putCachedBlockLocked(&block)
	c.mu.Unlock()
	return &block, nil
}

func (c *rpcClient) tx(ctx context.Context, hash string) (*Tx, error) {
	raw, err := c.callCtx(ctx, "nusa_getTx", []interface{}{hash})
	if err != nil || raw == nil {
		return nil, err
	}
	var tx Tx
	if err := jsonv2.Unmarshal(raw, &tx); err != nil {
		return nil, err
	}
	if tx.Hash == "" || !strings.EqualFold(tx.Hash, hash) {
		return nil, fmt.Errorf("node RPC returned a different transaction")
	}
	return &tx, nil
}

func (c *rpcClient) addressInfo(ctx context.Context, addr string) (balance, sequence string, err error) {
	rawBal, err := c.callCtx(ctx, "nusa_getBalance", []interface{}{addr})
	if err != nil {
		return "", "", err
	}
	rawSeq, err := c.callCtx(ctx, "nusa_getSequence", []interface{}{addr})
	if err != nil {
		return "", "", err
	}
	if err := json.Unmarshal(rawBal, &balance); err != nil {
		return "", "", err
	}
	if err := json.Unmarshal(rawSeq, &sequence); err != nil {
		return "", "", err
	}
	return balance, sequence, nil
}

// ---------------------------------------------------------------- HTTP API

type server struct {
	rpc     *rpcClient
	index   *indexStore // nil = stateless proxy mode
	indexer *indexer    // nil when index is nil (tests may set index alone)
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// nodeError maps RPC failures: an "invalid address"-style rejection from
// the node is the caller's fault (400); anything else is a bad gateway.
func (s *server) nodeError(w http.ResponseWriter, err error) {
	if strings.Contains(err.Error(), "Invalid address") {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeError(w, http.StatusBadGateway, err.Error())
}

// proxyExplorer forwards one of the node's phase-5 HTTP explorer
// endpoints and passes its JSON object through unchanged (unknown
// fields included), except that ensureArrays keys are guaranteed to
// be present as JSON arrays so the frontend never sees null/missing.
// Error mapping, so an older node degrades gracefully instead of
// crashing or faking data:
//   - node unreachable / non-JSON / unexpected status -> 502
//   - node 400/404 with a JSON {"error": "..."} body   -> same status
//   - node 404 without a JSON error (route absent on an
//     older node)                                       -> 502 naming
//     the missing endpoint
func (s *server) proxyExplorer(w http.ResponseWriter, r *http.Request, nodePath string, ensureArrays ...string) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.rpc.base+nodePath, nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, "building node request failed")
		return
	}
	req.Header.Set("Accept-Encoding", "identity")
	if s.rpc.apiKey != "" {
		req.Header.Set("x-api-key", s.rpc.apiKey)
	}
	resp, err := s.rpc.http.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway,
			s.rpc.transportError("node unreachable", err).Error())
		return
	}
	defer resp.Body.Close()
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		writeError(w, http.StatusBadGateway, "node explorer response encoding unsupported")
		return
	}
	if resp.ContentLength > 4<<20 {
		writeError(w, http.StatusBadGateway, "node explorer response too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("reading node response: %v", err))
		return
	}
	if len(body) > 4<<20 {
		writeError(w, http.StatusBadGateway, "node explorer response too large")
		return
	}

	if resp.StatusCode != http.StatusOK {
		var nodeErr struct {
			Error string `json:"error"`
		}
		if jsonv2.Unmarshal(body, &nodeErr) == nil && nodeErr.Error != "" &&
			(resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound) {
			writeError(w, resp.StatusCode, nodeErr.Error)
			return
		}
		if resp.StatusCode == http.StatusNotFound {
			writeError(w, http.StatusBadGateway, fmt.Sprintf(
				"node does not provide GET %s (explorer endpoint missing — node may predate phase 5)", nodePath))
			return
		}
		writeError(w, http.StatusBadGateway, fmt.Sprintf(
			"node explorer endpoint GET %s returned HTTP %d", nodePath, resp.StatusCode))
		return
	}

	var obj map[string]json.RawMessage
	if err := jsonv2.Unmarshal(body, &obj); err != nil || obj == nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf(
			"node explorer endpoint GET %s returned non-object JSON", nodePath))
		return
	}
	for _, key := range ensureArrays {
		if raw, ok := obj[key]; !ok || string(raw) == "null" {
			obj[key] = json.RawMessage("[]")
		}
	}
	writeJSON(w, http.StatusOK, obj)
}

// indexUnavailable writes the fail-closed 503 used when the index has
// not synced yet: unknown is reported as unknown, never as empty/404.
func (s *server) indexUnavailable(w http.ResponseWriter) {
	msg := "index not yet synced"
	if s.indexer != nil {
		if st := s.indexer.status(); st.LastError != "" {
			msg += ": " + st.LastError
		}
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
		"error": msg, "indexed": false, "rpc_url": s.rpc.diagnosticOrigin(),
	})
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	body := map[string]interface{}{
		"status": "ok", "service": "nusa-explorer-backend", "rpc_url": s.rpc.diagnosticOrigin(),
		"indexed": s.index != nil,
	}
	status := http.StatusOK
	if s.index != nil {
		stats := s.index.Stats()
		body["indexed_tip_height"] = nil
		if stats.Indexed {
			body["indexed_tip_height"] = stats.TipHeight
		}
		if s.indexer != nil {
			if st := s.indexer.status(); st.LastError != "" {
				body["status"] = "degraded"
				body["last_poll_error"] = st.LastError
				if !stats.Indexed {
					status = http.StatusServiceUnavailable
				}
			}
		}
	}
	writeJSON(w, status, body)
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	if s.index == nil {
		writeError(w, http.StatusServiceUnavailable, "indexer disabled (EXPLORER_INDEX_ENABLED=false); no index stats")
		return
	}
	stats := s.index.Stats()
	body := map[string]interface{}{
		"indexed": stats.Indexed, "rpc_url": s.rpc.diagnosticOrigin(),
		"block_count": stats.BlockCount, "tx_count": stats.TxCount,
		"module_op_count": stats.ModuleOpCount, "address_count": stats.AddressCount,
		"total_fees": stats.TotalFees,
		"tip_height": nil, "tip_hash": nil, "tip_ts": nil, "first_height": nil,
		"node_tip_height": nil, "node_tip_hash": nil,
		"last_poll_success_at": nil, "last_poll_error": "",
		"reorg_count": 0, "blocks_dropped_reorg": 0, "stale": true,
	}
	if stats.Indexed {
		body["tip_height"] = stats.TipHeight
		body["tip_hash"] = stats.TipHash
		body["tip_ts"] = stats.TipTs
		body["first_height"] = stats.FirstHeight
	}
	if s.indexer != nil {
		st := s.indexer.status()
		body["last_poll_error"] = st.LastError
		body["reorg_count"] = st.ReorgCount
		body["blocks_dropped_reorg"] = st.BlocksDropped
		body["stale"] = st.LastError != "" || st.LastSuccessAt.IsZero() ||
			(st.NodeTip != nil && (!stats.Indexed || stats.TipHeight < st.NodeTip.Height))
		if !st.LastSuccessAt.IsZero() {
			body["last_poll_success_at"] = st.LastSuccessAt.Unix()
		}
		if st.NodeTip != nil {
			body["node_tip_height"] = st.NodeTip.Height
			body["node_tip_hash"] = st.NodeTip.Hash
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.index != nil {
		stats := s.index.Stats()
		if !stats.Indexed {
			s.indexUnavailable(w)
			return
		}
		body := map[string]interface{}{
			"tip_height": stats.TipHeight, "tip_hash": stats.TipHash,
			"tip_ts": stats.TipTs, "rpc_url": s.rpc.diagnosticOrigin(), "indexed": true,
			"indexed_block_count": stats.BlockCount, "indexed_tx_count": stats.TxCount,
			"stale": false, "last_poll_error": "",
		}
		if s.indexer != nil {
			st := s.indexer.status()
			body["last_poll_error"] = st.LastError
			body["stale"] = st.LastError != "" || st.LastSuccessAt.IsZero() ||
				(st.NodeTip != nil && stats.TipHeight < st.NodeTip.Height)
			if st.NodeTip != nil {
				body["node_tip_height"] = st.NodeTip.Height
				body["node_tip_hash"] = st.NodeTip.Hash
			}
		}
		writeJSON(w, http.StatusOK, body)
		return
	}
	tip, err := s.rpc.latestBlock(r.Context())
	if err != nil {
		s.nodeError(w, err)
		return
	}
	if tip == nil {
		writeError(w, http.StatusBadGateway, "node returned no latest block")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tip_height": tip.Height, "tip_hash": tip.Hash, "tip_ts": tip.Ts,
		"rpc_url": s.rpc.diagnosticOrigin(),
	})
}

func (s *server) handleBlocks(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = n
	}
	if limit > 100 {
		limit = 100
	}
	if s.index != nil {
		stats := s.index.Stats()
		if !stats.Indexed {
			s.indexUnavailable(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"tip_height": stats.TipHeight, "blocks": s.index.Blocks(limit), "indexed": true,
		})
		return
	}
	tip, err := s.rpc.latestBlock(r.Context())
	if err != nil {
		s.nodeError(w, err)
		return
	}
	if tip == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"blocks": []Block{}})
		return
	}
	blocks := make([]*Block, 0, limit)
	for h := tip.Height; ; h-- {
		block, err := s.rpc.block(r.Context(), h)
		if err != nil {
			s.nodeError(w, err)
			return
		}
		if block != nil {
			blocks = append(blocks, block)
		}
		if h == 0 || len(blocks) >= limit {
			break
		}
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].Height > blocks[j].Height })
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tip_height": tip.Height, "blocks": blocks,
	})
}

func (s *server) handleBlock(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/blocks/")
	wantTxs := strings.HasSuffix(rest, "/txs")
	heightStr := strings.TrimSuffix(rest, "/txs")
	height, err := strconv.ParseUint(heightStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "block height must be a non-negative integer")
		return
	}
	if s.index != nil {
		block, ok := s.index.Block(height)
		if !ok {
			if !s.index.Stats().Indexed {
				s.indexUnavailable(w)
				return
			}
			writeError(w, http.StatusNotFound, fmt.Sprintf("block %d not in index (beyond indexed tip?)", height))
			return
		}
		if wantTxs {
			body := map[string]interface{}{
				"height": block.Height, "hash": block.Hash, "prev_hash": block.PrevHash,
				"timestamp": block.Ts, "ts": block.Ts, "tx_count": block.TxCount,
				"txs": block.Txs, "module_ops": block.ModuleOps,
			}
			if block.Proposer != "" {
				body["proposer"] = block.Proposer
			}
			if block.StateRoot != "" {
				body["state_root"] = block.StateRoot
			}
			writeJSON(w, http.StatusOK, body)
			return
		}
		writeJSON(w, http.StatusOK, block.Block)
		return
	}
	if wantTxs {
		// {height,hash,prev_hash,timestamp,txs:[{hash,from,to,amount,
		// fee,sequence,status}],module_ops:[{op_id,path,signer,success}]}
		s.proxyExplorer(w, r, fmt.Sprintf("/explorer/block/%d", height), "txs", "module_ops")
		return
	}
	block, err := s.rpc.block(r.Context(), height)
	if err != nil {
		s.nodeError(w, err)
		return
	}
	if block == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("block %d not found (beyond tip?)", height))
		return
	}
	writeJSON(w, http.StatusOK, block)
}

func (s *server) handleTx(w http.ResponseWriter, r *http.Request) {
	hash := strings.TrimPrefix(r.URL.Path, "/api/tx/")
	if hash == "" || strings.Contains(hash, "/") {
		writeError(w, http.StatusBadRequest, "tx hash required")
		return
	}
	if s.index != nil {
		tx, ok := s.index.Tx(hash)
		if !ok {
			if !s.index.Stats().Indexed {
				s.indexUnavailable(w)
				return
			}
			writeError(w, http.StatusNotFound, "tx not found in index")
			return
		}
		writeJSON(w, http.StatusOK, tx)
		return
	}
	tx, err := s.rpc.tx(r.Context(), hash)
	if err != nil {
		s.nodeError(w, err)
		return
	}
	if tx == nil {
		writeError(w, http.StatusNotFound, "tx not found")
		return
	}
	writeJSON(w, http.StatusOK, tx)
}

func (s *server) handleAddress(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/address/")
	wantHistory := strings.HasSuffix(rest, "/history")
	wantTxs := strings.HasSuffix(rest, "/txs")
	addr := strings.TrimSuffix(strings.TrimSuffix(rest, "/history"), "/txs")
	if addr == "" || strings.Contains(addr, "/") {
		writeError(w, http.StatusBadRequest, "address required")
		return
	}
	if wantTxs {
		if s.index == nil {
			writeError(w, http.StatusServiceUnavailable, "indexer disabled (EXPLORER_INDEX_ENABLED=false); address txs need the index")
			return
		}
		if !s.index.Stats().Indexed {
			s.indexUnavailable(w)
			return
		}
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				writeError(w, http.StatusBadRequest, "limit must be a positive integer")
				return
			}
			limit = n
		}
		if limit > 1000 {
			limit = 1000
		}
		txs := s.index.AddressTxs(addr, limit)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"address": addr, "txs": txs, "count": len(txs),
			"indexed_tip_height": s.index.Stats().TipHeight,
		})
		return
	}
	if wantHistory && s.index != nil {
		if !s.index.Stats().Indexed {
			s.indexUnavailable(w)
			return
		}
		// History comes from the index; balance is live node state.
		// If the node is down, history is still served honestly with
		// balance null + the error named (never a fabricated balance).
		body := map[string]interface{}{
			"address": addr, "balance": nil,
			"history":            s.index.AddressHistory(addr, 200),
			"indexed_tip_height": s.index.Stats().TipHeight,
		}
		if balance, _, err := s.rpc.addressInfo(r.Context(), addr); err == nil {
			body["balance"] = balance
		} else if strings.Contains(err.Error(), "Invalid address") {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		} else {
			body["balance_error"] = err.Error()
		}
		writeJSON(w, http.StatusOK, body)
		return
	}
	if wantHistory {
		// {address,balance,history:[{height,kind,...}]}
		s.proxyExplorer(w, r, "/explorer/address/"+url.PathEscape(addr)+"/history", "history")
		return
	}
	balance, sequence, err := s.rpc.addressInfo(r.Context(), addr)
	if err != nil {
		s.nodeError(w, err)
		return
	}
	body := map[string]interface{}{
		"address": addr, "balance": balance, "sequence": sequence,
	}
	if s.index != nil && s.index.Stats().Indexed {
		body["indexed_tx_count"] = s.index.AddressTxCount(addr)
		body["indexed_tip_height"] = s.index.Stats().TipHeight
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) handleSupply(w http.ResponseWriter, r *http.Request) {
	s.proxyExplorer(w, r, "/supply")
}

func (s *server) handleCirculatingSupply(w http.ResponseWriter, r *http.Request) {
	s.proxyExplorer(w, r, "/circulating-supply")
}

func (s *server) handleUbiPool(w http.ResponseWriter, r *http.Request) {
	s.proxyExplorer(w, r, "/ubi/pool")
}

func (s *server) handleUbiStatus(w http.ResponseWriter, r *http.Request) {
	addr := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/ubi/status/"))
	if addr == "" || strings.Contains(addr, "/") {
		writeError(w, http.StatusBadRequest, "address required")
		return
	}
	s.proxyExplorer(w, r, "/ubi/status/"+url.PathEscape(addr))
}

// Public read-only module catalogue. Never proxy an arbitrary user-supplied route.
var moduleReadPaths = map[string]string{
	"tokens":     "/token/list",
	"nfts":       "/nft/collections",
	"dex":        "/dex/pools",
	"lending":    "/lending/pools",
	"stablecoin": "/stablecoin/stats",
	"bridge":     "/bridge/stats",
	"wasm":       "/wasm/stats",
	"governance": "/governance/proposals",
	"rollups":    "/rollups/stats",
	"gamefi":     "/gamefi/stats",
}

func (s *server) handleModuleRead(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/api/modules/")
	nodePath, ok := moduleReadPaths[key]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown public module")
		return
	}
	s.proxyExplorer(w, r, nodePath)
}

func (s *server) handleValidators(w http.ResponseWriter, r *http.Request) {
	s.proxyExplorer(w, r, "/p2p/status")
}

func (s *server) handleTokenBalance(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/token/balance/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		writeError(w, http.StatusBadRequest, "token and address required")
		return
	}
	token := url.PathEscape(strings.TrimSpace(parts[0]))
	addr := url.PathEscape(strings.TrimSpace(parts[1]))
	s.proxyExplorer(w, r, "/token/balance/"+token+"/"+addr)
}

type ipBucket struct {
	tokens   float64
	lastSeen time.Time
}

type ipRateLimiter struct {
	mu            sync.Mutex
	rps           float64
	burst         float64
	maxTrackedIPs int
	buckets       map[string]*ipBucket
	nowFn         func() time.Time
}

func newIPRateLimiter(rps, burst float64, maxTrackedIPs int) *ipRateLimiter {
	if rps <= 0 {
		rps = 10
	}
	if burst < 1 {
		burst = 30
	}
	if maxTrackedIPs <= 0 {
		maxTrackedIPs = 10000
	}
	return &ipRateLimiter{
		rps:           rps,
		burst:         burst,
		maxTrackedIPs: maxTrackedIPs,
		buckets:       make(map[string]*ipBucket),
		nowFn:         time.Now,
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if trimmed := strings.TrimSpace(r.RemoteAddr); trimmed != "" {
		return trimmed
	}
	return "unknown"
}

func (l *ipRateLimiter) allow(ip string) bool {
	now := l.nowFn()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= l.maxTrackedIPs {
			cutoff := now.Add(-5 * time.Minute)
			for k, v := range l.buckets {
				if v.lastSeen.Before(cutoff) {
					delete(l.buckets, k)
				}
			}
			for len(l.buckets) >= l.maxTrackedIPs {
				for k := range l.buckets {
					delete(l.buckets, k)
					break
				}
			}
		}
		l.buckets[ip] = &ipBucket{tokens: l.burst - 1.0, lastSeen: now}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rps
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.lastSeen = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (l *ipRateLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(clientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func envFloat(key string, fallback float64) float64 {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v > 0 {
			return v
		}
	}
	return fallback
}

func parseAllowedOrigins() []string {
	raw := strings.TrimSpace(os.Getenv("EXPLORER_CORS_ORIGINS"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		clean := strings.TrimRight(strings.TrimSpace(part), "/")
		if clean != "" && clean != "*" {
			out = append(out, clean)
		}
	}
	return out
}

func cors(next http.Handler) http.Handler {
	allowedOrigins := parseAllowedOrigins()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		// Empty allowlist = same-origin only: no CORS header, never "*"
		// (audit v2, batch 5). Set EXPLORER_CORS_ORIGINS to allow origins.
		if origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/"); origin != "" {
			for _, o := range allowedOrigins {
				if strings.EqualFold(o, origin) {
					w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
					w.Header().Set("Vary", "Origin")
					break
				}
			}
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// routes is the full API mux (shared by main and tests).
func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/blocks", s.handleBlocks)
	mux.HandleFunc("/api/blocks/", s.handleBlock)
	mux.HandleFunc("/api/tx/", s.handleTx)
	mux.HandleFunc("/api/address/", s.handleAddress)
	mux.HandleFunc("/api/supply", s.handleSupply)
	mux.HandleFunc("/api/circulating-supply", s.handleCirculatingSupply)
	mux.HandleFunc("/api/ubi/pool", s.handleUbiPool)
	mux.HandleFunc("/api/ubi/status/", s.handleUbiStatus)
	mux.HandleFunc("/api/validators", s.handleValidators)
	mux.HandleFunc("/api/modules/", s.handleModuleRead)
	mux.HandleFunc("/api/token/balance/", s.handleTokenBalance)
	return mux
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if v, err := time.ParseDuration(raw); err == nil && v > 0 {
			return v
		}
		log.Printf("warning: ignoring invalid %s=%q (want Go duration like 2s)", key, raw)
	}
	return fallback
}

func envUint(key string, fallback uint64) uint64 {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return v
		}
		log.Printf("warning: ignoring invalid %s=%q", key, raw)
	}
	return fallback
}

func main() {
	rpcURL := envOr("EXPLORER_RPC_URL", "http://127.0.0.1:8545")
	rpcAPIKey := os.Getenv("RPC_API_KEY")
	listen := envOr("EXPLORER_LISTEN", "127.0.0.1:8090")
	if os.Getenv("DATABASE_URL") != "" {
		log.Println("note: DATABASE_URL is set but unused — the explorer index is a local JSONL store (EXPLORER_INDEX_DIR), not Postgres")
	}

	s := &server{rpc: newRPCClient(rpcURL, rpcAPIKey)}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !strings.EqualFold(strings.TrimSpace(os.Getenv("EXPLORER_INDEX_ENABLED")), "false") {
		indexDir := envOr("EXPLORER_INDEX_DIR", "./explorer-index-data")
		store, err := openIndexStore(indexDir)
		if err != nil {
			// Fail closed: never silently fall back to proxying when
			// the operator asked for an index that cannot be trusted.
			log.Fatalf("explorer index store %s: %v", indexDir, err)
		}
		defer store.Close()
		s.index = store
		s.indexer = newIndexer(s.rpc, store,
			envDuration("EXPLORER_POLL_INTERVAL", 2*time.Second),
			envDuration("EXPLORER_POLL_MAX_BACKOFF", 60*time.Second),
			int(envUint("EXPLORER_INDEX_BATCH", 500)),
			envUint("EXPLORER_INDEX_START_HEIGHT", 0))
		if stats := store.Stats(); stats.Indexed {
			log.Printf("explorer index loaded from %s: %d blocks, tip %d (%s), %d txs",
				indexDir, stats.BlockCount, stats.TipHeight, stats.TipHash, stats.TxCount)
		} else {
			log.Printf("explorer index at %s is empty; polling node %s to sync", indexDir, s.rpc.diagnosticOrigin())
		}
		go s.indexer.Run(ctx)
	} else {
		log.Println("EXPLORER_INDEX_ENABLED=false: stateless RPC proxy mode (no persistent index)")
	}

	mux := s.routes()
	if staticDir := strings.TrimSpace(os.Getenv("EXPLORER_STATIC_DIR")); staticDir != "" {
		mux.Handle("/", http.FileServer(http.Dir(staticDir)))
		log.Printf("serving static frontend from %s at /", staticDir)
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"service": "nusa-explorer-backend",
				"endpoints": []string{"/health", "/api/status", "/api/stats", "/api/blocks?limit=20",
					"/api/blocks/{height}", "/api/blocks/{height}/txs", "/api/tx/{hash}",
					"/api/address/{addr}", "/api/address/{addr}/history", "/api/address/{addr}/txs"},
			})
		})
	}

	limiter := newIPRateLimiter(
		envFloat("EXPLORER_RATE_LIMIT_RPS", 10),
		envFloat("EXPLORER_RATE_LIMIT_BURST", 30),
		10000,
	)

	log.Printf("nusa explorer backend listening on %s (node RPC %s)", listen, s.rpc.diagnosticOrigin())
	srv := &http.Server{
		Addr:              listen,
		Handler:           cors(limiter.middleware(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
