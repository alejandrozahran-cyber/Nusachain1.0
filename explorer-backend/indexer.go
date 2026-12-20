// Nusa Chain explorer backend (phase 4; tx/address history phase 5).
//
// Honest design: this is a STATELESS RPC proxy with a small in-memory
// cache, not a database indexer. The old version claimed to index into
// PostgreSQL but never actually fetched a single block (the indexing loop
// was `select {}`), hardcoded a wrong DB URL/password, and its handlers
// returned {"status":"ok"} stubs. The node already stores blocks/txs in
// its own Postgres and serves them over JSON-RPC (nusa_getBlock,
// nusa_getLatestBlock, nusa_getTx, nusa_getBalance, nusa_getSequence),
// so the explorer API is a thin, honest translation layer over that RPC:
//
//	GET /health                      -> {"status":"ok", ...}
//	GET /api/status                  -> tip height/hash + node RPC URL
//	GET /api/blocks?limit=N          -> latest N blocks (default 20, max 100)
//	GET /api/blocks/{height}         -> one block (404 if beyond tip)
//	GET /api/blocks/{height}/txs     -> block detail incl. txs + module ops
//	GET /api/tx/{hash}               -> one tx (404 if unknown)
//	GET /api/address/{addr}          -> balance + sequence for a nusa1... address
//	GET /api/address/{addr}/history  -> balance + tx/module-op history
//
// The two history endpoints proxy the node's HTTP explorer endpoints
// (GET /explorer/block/{height}, GET /explorer/address/{addr}/history,
// phase 5) and pass their JSON through, only guaranteeing that the
// txs/module_ops/history arrays are present. Against an older node
// without those routes they degrade to 502 (never crash, never fake
// data); a node JSON error keeps its 400/404 semantics.
//
// Config (env):
//
//	EXPLORER_RPC_URL   node JSON-RPC base (default http://127.0.0.1:8545)
//	EXPLORER_LISTEN    listen address     (default 127.0.0.1:8090)
//	EXPLORER_STATIC_DIR  optional: also serve the static frontend from
//	                   this directory at / (same-origin mode)
//	RPC_API_KEY         optional node API key, forwarded on JSON-RPC POSTs
//	DATABASE_URL       accepted for compatibility but NOT used (no DB);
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
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultMaxBlockCache = 10000

type Block struct {
	Height   uint64 `json:"height"`
	Hash     string `json:"hash"`
	PrevHash string `json:"prev_hash"`
	Ts       int64  `json:"ts"`
	TxCount  uint64 `json:"tx_count"`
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

func newRPCClient(base, apiKey string) *rpcClient {
	return &rpcClient{
		base:          strings.TrimRight(base, "/"),
		apiKey:        apiKey,
		http:          &http.Client{Timeout: 10 * time.Second},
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
	Result json.RawMessage `json:"result"`
	Error  *struct {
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
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("x-api-key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("node RPC unreachable at %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var decoded rpcResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("node RPC returned non-JSON (HTTP %d)", resp.StatusCode)
	}
	if decoded.Error != nil {
		return nil, fmt.Errorf("%s: %s", method, decoded.Error.Message)
	}
	if string(decoded.Result) == "null" || len(decoded.Result) == 0 {
		return nil, nil
	}
	return decoded.Result, nil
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
	var block Block
	if err := json.Unmarshal(raw, &block); err != nil {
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
	var block Block
	if err := json.Unmarshal(raw, &block); err != nil {
		return nil, err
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
	if err := json.Unmarshal(raw, &tx); err != nil {
		return nil, err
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

type server struct{ rpc *rpcClient }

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
		writeError(w, http.StatusBadGateway, fmt.Sprintf("building node request: %v", err))
		return
	}
	if s.rpc.apiKey != "" {
		req.Header.Set("x-api-key", s.rpc.apiKey)
	}
	resp, err := s.rpc.http.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway,
			fmt.Sprintf("node unreachable at %s: %v", s.rpc.base, err))
		return
	}
	defer resp.Body.Close()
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
		if json.Unmarshal(body, &nodeErr) == nil && nodeErr.Error != "" &&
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
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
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

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok", "service": "nusa-explorer-backend", "rpc_url": s.rpc.base,
	})
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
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
		"rpc_url": s.rpc.base,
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
	addr := strings.TrimSuffix(rest, "/history")
	if addr == "" || strings.Contains(addr, "/") {
		writeError(w, http.StatusBadRequest, "address required")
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
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"address": addr, "balance": balance, "sequence": sequence,
	})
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
	mux.HandleFunc("/api/blocks", s.handleBlocks)
	mux.HandleFunc("/api/blocks/", s.handleBlock)
	mux.HandleFunc("/api/tx/", s.handleTx)
	mux.HandleFunc("/api/address/", s.handleAddress)
	mux.HandleFunc("/api/supply", s.handleSupply)
	mux.HandleFunc("/api/circulating-supply", s.handleCirculatingSupply)
	mux.HandleFunc("/api/ubi/pool", s.handleUbiPool)
	mux.HandleFunc("/api/ubi/status/", s.handleUbiStatus)
	mux.HandleFunc("/api/validators", s.handleValidators)
	mux.HandleFunc("/api/token/balance/", s.handleTokenBalance)
	return mux
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	rpcURL := envOr("EXPLORER_RPC_URL", "http://127.0.0.1:8545")
	rpcAPIKey := os.Getenv("RPC_API_KEY")
	listen := envOr("EXPLORER_LISTEN", "127.0.0.1:8090")
	if os.Getenv("DATABASE_URL") != "" {
		log.Println("note: DATABASE_URL is set but unused — explorer backend is a stateless RPC proxy (no DB indexing)")
	}

	s := &server{rpc: newRPCClient(rpcURL, rpcAPIKey)}
	mux := s.routes()
	if staticDir := strings.TrimSpace(os.Getenv("EXPLORER_STATIC_DIR")); staticDir != "" {
		mux.Handle("/", http.FileServer(http.Dir(staticDir)))
		log.Printf("serving static frontend from %s at /", staticDir)
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"service": "nusa-explorer-backend",
				"endpoints": []string{"/health", "/api/status", "/api/blocks?limit=20",
					"/api/blocks/{height}", "/api/blocks/{height}/txs", "/api/tx/{hash}",
					"/api/address/{addr}", "/api/address/{addr}/history"},
			})
		})
	}

	limiter := newIPRateLimiter(
		envFloat("EXPLORER_RATE_LIMIT_RPS", 10),
		envFloat("EXPLORER_RATE_LIMIT_BURST", 30),
		10000,
	)

	log.Printf("nusa explorer backend listening on %s (node RPC %s)", listen, rpcURL)
	srv := &http.Server{
		Addr:              listen,
		Handler:           cors(limiter.middleware(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Fatal(srv.ListenAndServe())
}
