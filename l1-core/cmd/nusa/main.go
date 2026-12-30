package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/mempool"
	_ "github.com/lib/pq"
)

const (
	version        = "1.0.0"
	defaultPort    = "8081"
	defaultRustRPC = "http://127.0.0.1:8545"
	banner         = `
╔═══════════════════════════════════════════╗
║                                           ║
║           🔥 ZRAX CHAIN 🔥                ║
║   Non-authoritative Event Sidecar (Go)    ║
║                                           ║
║          Version: %s                  ║
║                                           ║
╚═══════════════════════════════════════════╝
`
)

// Batch 50 honesty: the Go sidecar implements NO post-quantum
// signature scheme (see pkg/crypto: Ed25519 + Kyber512 KEM only).
// ML-DSA-44 exists on the Rust side (hybrid tx v4, off by
// default) and does not cover this sidecar, so /v1/crypto/schemes
// reports schemes=[] and lists every Dilithium/SPHINCS+ variant
// as not_implemented instead of claiming ML-DSA-44 as default.
var pqSchemes = []string{}

var pqSchemesNotImplemented = []string{
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
	"Dilithium2", "Dilithium3", "Dilithium5",
	"Dilithium2-AES", "Dilithium3-AES", "Dilithium5-AES",
	"SPHINCS+-SHA2-128f-simple", "SPHINCS+-SHA2-128s-simple",
	"SPHINCS+-SHA2-192f-simple", "SPHINCS+-SHA2-192s-simple",
	"SPHINCS+-SHA2-256f-simple", "SPHINCS+-SHA2-256s-simple",
}

// sidecarConfig is the Go sidecar's network/auth posture
// (batch 24): localhost bind by default, CORS allowlist (never
// "*"), and a shared event-ingestion token. The optional sidecar-only
// mirror DB requires an explicitly named DSN and a token. Never inherit
// the Rust node's generic DATABASE_URL; the mirror is not canonical state.
type sidecarConfig struct {
	bindAddr     string
	port         string
	eventToken   string
	corsOrigins  []string
	dbURL        string
	dbConfigured bool
}

func loadSidecarConfig(getenv func(string) string) (sidecarConfig, error) {
	cfg := sidecarConfig{
		bindAddr: strings.TrimSpace(getenv("NUSA_GO_BIND_ADDR")),
		port:     strings.TrimSpace(getenv("NUSA_GO_PORT")),
	}
	if cfg.bindAddr == "" {
		cfg.bindAddr = "127.0.0.1"
	}
	// Normalize a bracketed IPv6 literal before net.JoinHostPort.
	if strings.HasPrefix(cfg.bindAddr, "[") && strings.HasSuffix(cfg.bindAddr, "]") {
		cfg.bindAddr = strings.TrimSuffix(strings.TrimPrefix(cfg.bindAddr, "["), "]")
	}
	if cfg.port == "" {
		cfg.port = defaultPort
	}
	if _, err := strconv.Atoi(cfg.port); err != nil {
		return cfg, fmt.Errorf("NUSA_GO_PORT %q is not a port number", cfg.port)
	}
	cfg.eventToken = strings.TrimSpace(getenv("NUSA_GO_EVENT_TOKEN"))
	if cfg.eventToken == "" {
		cfg.eventToken = strings.TrimSpace(getenv("GO_EVENT_TOKEN"))
	}
	if cfg.eventToken == "" {
		// Without authentication the boundary must really be a local
		// literal loopback address, not a wildcard or DNS hostname.
		ip := net.ParseIP(cfg.bindAddr)
		if ip == nil || !ip.IsLoopback() {
			return cfg, fmt.Errorf("non-loopback NUSA_GO_BIND_ADDR requires NUSA_GO_EVENT_TOKEN/GO_EVENT_TOKEN")
		}
	}
	if strings.TrimSpace(getenv("DATABASE_URL")) != "" {
		return cfg, fmt.Errorf("generic DATABASE_URL is not supported by the Go sidecar; use a dedicated mirror database via NUSA_GO_DATABASE_URL or leave persistence disabled")
	}
	cfg.dbURL = strings.TrimSpace(getenv("NUSA_GO_DATABASE_URL"))
	cfg.dbConfigured = cfg.dbURL != ""
	if cfg.dbConfigured && cfg.eventToken == "" {
		return cfg, fmt.Errorf("NUSA_GO_DATABASE_URL requires NUSA_GO_EVENT_TOKEN/GO_EVENT_TOKEN; refusing unauthenticated mirror ingestion")
	}
	for _, origin := range strings.Split(getenv("NUSA_GO_CORS_ORIGINS"), ",") {
		origin = strings.TrimSpace(origin)
		if origin == "" {
			continue
		}
		if origin == "*" {
			return cfg, fmt.Errorf(
				"NUSA_GO_CORS_ORIGINS must be an explicit allowlist, not wildcard")
		}
		cfg.corsOrigins = append(cfg.corsOrigins, origin)
	}
	return cfg, nil
}

// requireEventAuth guards mutating ingestion endpoints. With a
// token configured, callers must send `Authorization: Bearer
// <token>` or `X-Zarax-Event-Token: <token>` (constant-time
// compare). With no token (only possible without a database and with a
// literal loopback bind — loadSidecarConfig fails closed otherwise)
// the local bind is the boundary.
func requireEventAuth(token string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token == "" {
			next(w, r)
			return
		}
		presented := strings.TrimSpace(r.Header.Get("X-Zarax-Event-Token"))
		if presented == "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(auth, "Bearer ") {
				presented = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			}
		}
		if subtle.ConstantTimeCompare([]byte(presented), []byte(token)) != 1 {
			http.Error(w, "unauthorized: event token required", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

type BlockProducedEvent struct {
	Height     uint64 `json:"height"`
	Hash       string `json:"hash"`
	PrevHash   string `json:"prev_hash"`
	Timestamp  int64  `json:"ts"`
	TxCount    uint32 `json:"tx_count"`
	Successful int    `json:"successful"`
	Failed     int    `json:"failed"`
}

type TxAppliedEvent struct {
	Hash     string `json:"hash"`
	Height   uint64 `json:"height"`
	From     string `json:"from"`
	To       string `json:"to"`
	Amount   string `json:"amount"`
	Fee      string `json:"fee"`
	Sequence uint64 `json:"sequence"`
	Status   string `json:"status"`
	TS       int64  `json:"ts"`
}

// maxStoredHeaders bounds the in-memory per-height header store
// the light-client HeaderFetcher serves from (batch 50).
const maxStoredHeaders = 10000
const maxObservedBlockHashBytes = 128

type EventStore struct {
	mu        sync.RWMutex
	LastBlock *BlockProducedEvent
	LastTx    *TxAppliedEvent
	TxTotal   uint64
	// headers holds the real observed block event per height.
	// The fetcher must fail closed on any missing height instead
	// of fabricating a header from the latest block's hash.
	headers map[uint64]BlockProducedEvent
	// Arrival order is not height order. This bounds the cache by the
	// highest observed height without treating any event as a certificate.
	headerHighWater uint64
	logMu           sync.Mutex
	logFile         *os.File
	logPath         string
	db              *sql.DB
	rustRPC         string
	mempool         *mempool.Mempool
	// The simulator itself has no mutex; serialize all HTTP submissions
	// and take statistics under the same read/write lock.
	mempoolMu sync.RWMutex
	modules   *moduleRegistry
	idemMu    sync.Mutex
	idemMap   map[string]idemEntry
}

// maxEventBodyBytes caps ingestion bodies (batch 50): events and
// mempool submissions are small JSON; an unbounded decoder is a
// memory-exhaustion vector on an authenticated-but-shared network.
const maxEventBodyBytes = 1 << 20

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxEventBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("expected JSON object")
	}
	// The v1 observer producer has an explicit, case-sensitive schema.
	// json/v2 rejects duplicate (including escaped) member names, invalid
	// Unicode and trailing values. Refuse unknown members as well so case
	// aliases do not silently alter a field or burn an idempotency key.
	// The same bound applies before parsing, and this is only observer
	// ingestion; it does not change Rust transaction/consensus validation.
	return jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true))
}

func (s *EventStore) handleBlock(w http.ResponseWriter, r *http.Request) {
	var event BlockProducedEvent
	if err := decodeJSONBody(w, r, &event); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := validateBlockEvent(&event); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Claim the idempotency key only after the request is valid:
	// a malformed first attempt must not burn the key and make the
	// corrected retry look like a deduped success (batch 50).
	switch s.claimIdempotency(r, event) {
	case idemDeduped:
		writeJSON(w, map[string]any{"ok": true, "deduped": true})
		return
	case idemConflict:
		http.Error(w, "idempotency key conflicts with a different event", http.StatusConflict)
		return
	case idemInvalid:
		http.Error(w, "invalid idempotency event", http.StatusBadRequest)
		return
	case idemRejected:
		http.Error(w, "idempotency key too long or store full", http.StatusTooManyRequests)
		return
	}
	s.mu.Lock()
	s.LastBlock = &event
	if s.headers == nil {
		s.headers = make(map[uint64]BlockProducedEvent)
	}
	s.retainObservedHeaderLocked(event)
	s.mu.Unlock()
	s.appendLog("block_produced", event)
	s.persistBlock(event)
	if s.modules != nil {
		s.modules.onBlock(event)
	}
	log.Printf("⛓️  Block #%d received (txs: %d, success: %d, failed: %d)", event.Height, event.TxCount, event.Successful, event.Failed)
	writeJSON(w, map[string]any{"ok": true})
}

// Caller holds s.mu. Retain at most maxStoredHeaders distinct positive
// heights: (high-water - cap, high-water]. An old observation may still
// be logged/mirrored; it must not expand the in-memory header window.
func (s *EventStore) retainObservedHeaderLocked(event BlockProducedEvent) {
	previousCutoff := uint64(0)
	if s.headerHighWater > uint64(maxStoredHeaders) {
		previousCutoff = s.headerHighWater - uint64(maxStoredHeaders)
	}
	if event.Height > s.headerHighWater {
		s.headerHighWater = event.Height
	}
	cutoff := uint64(0)
	if s.headerHighWater > uint64(maxStoredHeaders) {
		cutoff = s.headerHighWater - uint64(maxStoredHeaders)
	}
	if cutoff > previousCutoff {
		// Normal sequential observations delete one old height. A sparse
		// or very large jump scans the bounded cache instead of iterating
		// every missing height.
		if cutoff-previousCutoff <= uint64(len(s.headers)) {
			for h := previousCutoff + 1; h <= cutoff; h++ {
				delete(s.headers, h)
			}
		} else {
			for h := range s.headers {
				if h <= cutoff {
					delete(s.headers, h)
				}
			}
		}
	}
	if event.Height > cutoff {
		s.headers[event.Height] = event
	}
}

func (s *EventStore) handleTx(w http.ResponseWriter, r *http.Request) {
	var event TxAppliedEvent
	if err := decodeJSONBody(w, r, &event); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := validateTxEvent(&event); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch s.claimIdempotency(r, event) {
	case idemDeduped:
		writeJSON(w, map[string]any{"ok": true, "deduped": true})
		return
	case idemConflict:
		http.Error(w, "idempotency key conflicts with a different event", http.StatusConflict)
		return
	case idemInvalid:
		http.Error(w, "invalid idempotency event", http.StatusBadRequest)
		return
	case idemRejected:
		http.Error(w, "idempotency key too long or store full", http.StatusTooManyRequests)
		return
	}
	s.mu.Lock()
	s.LastTx = &event
	s.TxTotal++
	s.mu.Unlock()
	s.appendLog("tx_applied", event)
	s.persistTx(event)
	if s.modules != nil {
		s.modules.onTx(event)
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *EventStore) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, map[string]any{
		"ok":        true,
		"lastBlock": s.LastBlock,
		"lastTx":    s.LastTx,
		"txTotal":   s.TxTotal,
	})
}

func (s *EventStore) handleLatestBlock(w http.ResponseWriter, _ *http.Request) {
	if s.db == nil {
		http.Error(w, "db not configured", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	row := s.db.QueryRowContext(ctx, "SELECT height, hash, prev_hash, ts, tx_count FROM zarax_sidecar_events.blocks ORDER BY height DESC LIMIT 1")
	var height int64
	var hash, prevHash string
	var ts int64
	var txCount int
	if err := row.Scan(&height, &hash, &prevHash, &ts, &txCount); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{
		"height":   height,
		"hash":     hash,
		"prevHash": prevHash,
		"ts":       ts,
		"txCount":  txCount,
	})
}

func (s *EventStore) handleListBlocks(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		http.Error(w, "db not configured", http.StatusServiceUnavailable)
		return
	}
	page := parsePage(r)
	limit := parseLimit(r)
	offset := (page - 1) * limit

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	rows, err := s.db.QueryContext(ctx, `
		SELECT height, hash, prev_hash, ts, tx_count
		FROM zarax_sidecar_events.blocks
		ORDER BY height DESC
		LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	out := make([]map[string]any, 0, limit)
	for rows.Next() {
		var height int64
		var hash, prevHash string
		var ts int64
		var txCount int
		if err := rows.Scan(&height, &hash, &prevHash, &ts, &txCount); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"height":   height,
			"hash":     hash,
			"prevHash": prevHash,
			"ts":       ts,
			"txCount":  txCount,
		})
	}
	writeJSON(w, map[string]any{
		"page":  page,
		"limit": limit,
		"items": out,
	})
}

func (s *EventStore) handleGetBlock(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		http.Error(w, "db not configured", http.StatusServiceUnavailable)
		return
	}
	heightStr := strings.TrimPrefix(r.URL.Path, "/v1/blocks/")
	if heightStr == "" {
		http.Error(w, "missing height", http.StatusBadRequest)
		return
	}
	var height int64
	if _, err := fmt.Sscanf(heightStr, "%d", &height); err != nil {
		http.Error(w, "invalid height", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	row := s.db.QueryRowContext(ctx, "SELECT height, hash, prev_hash, ts, tx_count FROM zarax_sidecar_events.blocks WHERE height=$1", height)
	var hash, prevHash string
	var ts int64
	var txCount int
	if err := row.Scan(&height, &hash, &prevHash, &ts, &txCount); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{
		"height":   height,
		"hash":     hash,
		"prevHash": prevHash,
		"ts":       ts,
		"txCount":  txCount,
	})
}

func (s *EventStore) handleListTxs(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		http.Error(w, "db not configured", http.StatusServiceUnavailable)
		return
	}
	page := parsePage(r)
	limit := parseLimit(r)
	offset := (page - 1) * limit

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	rows, err := s.db.QueryContext(ctx, `
		SELECT hash, height, from_addr, to_addr, amount::text, fee::text, sequence, status, ts
		FROM zarax_sidecar_events.transactions
		ORDER BY ts DESC
		LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	out := make([]map[string]any, 0, limit)
	for rows.Next() {
		var hash, from, to, amount, fee, status string
		var height, sequence, ts int64
		if err := rows.Scan(&hash, &height, &from, &to, &amount, &fee, &sequence, &status, &ts); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"hash":     hash,
			"height":   height,
			"from":     from,
			"to":       to,
			"amount":   amount,
			"fee":      fee,
			"sequence": sequence,
			"status":   status,
			"ts":       ts,
		})
	}
	writeJSON(w, map[string]any{
		"page":  page,
		"limit": limit,
		"items": out,
	})
}

func (s *EventStore) handleGetTx(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		http.Error(w, "db not configured", http.StatusServiceUnavailable)
		return
	}
	hash := strings.TrimPrefix(r.URL.Path, "/v1/tx/")
	if hash == "" {
		http.Error(w, "missing hash", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	row := s.db.QueryRowContext(ctx, `
		SELECT hash, height, from_addr, to_addr, amount::text, fee::text, sequence, status, ts
		FROM zarax_sidecar_events.transactions WHERE hash=$1
	`, hash)
	var height int64
	var from, to, amount, fee, status string
	var sequence int64
	var ts int64
	if err := row.Scan(&hash, &height, &from, &to, &amount, &fee, &sequence, &status, &ts); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{
		"hash":     hash,
		"height":   height,
		"from":     from,
		"to":       to,
		"amount":   amount,
		"fee":      fee,
		"sequence": sequence,
		"status":   status,
		"ts":       ts,
	})
}

func (s *EventStore) handleLatestTxs(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		http.Error(w, "db not configured", http.StatusServiceUnavailable)
		return
	}
	limit := 10
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if parsed, err := strconv.Atoi(limitStr); err == nil && parsed > 0 {
			if parsed > 100 {
				parsed = 100
			}
			limit = parsed
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	rows, err := s.db.QueryContext(ctx, `
		SELECT hash, height, from_addr, to_addr, amount::text, fee::text, sequence, status, ts
		FROM zarax_sidecar_events.transactions ORDER BY ts DESC LIMIT $1
	`, limit)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	out := make([]map[string]any, 0, limit)
	for rows.Next() {
		var hash, from, to, amount, fee, status string
		var height, sequence, ts int64
		if err := rows.Scan(&hash, &height, &from, &to, &amount, &fee, &sequence, &status, &ts); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"hash":     hash,
			"height":   height,
			"from":     from,
			"to":       to,
			"amount":   amount,
			"fee":      fee,
			"sequence": sequence,
			"status":   status,
			"ts":       ts,
		})
	}
	writeJSON(w, out)
}

func (s *EventStore) observedMempoolStats() (map[string]interface{}, int) {
	s.mempoolMu.RLock()
	defer s.mempoolMu.RUnlock()
	if s.mempool == nil {
		return map[string]interface{}{}, 0
	}
	stats := s.mempool.GetStats()
	seen := 0
	if s.mempool.SpamFilter != nil {
		seen = len(s.mempool.SpamFilter.SeenTx)
	}
	return stats, seen
}

func (s *EventStore) handleMempool(w http.ResponseWriter, _ *http.Request) {
	if s.rustRPC == "" {
		http.Error(w, "rust rpc not configured", http.StatusServiceUnavailable)
		return
	}
	size, err := fetchRustMempool(s.rustRPC)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	if s.mempool == nil {
		writeJSON(w, map[string]any{"size": size})
		return
	}
	stats, _ := s.observedMempoolStats()
	writeJSON(w, map[string]any{
		"rust_size": size,
		"go":        stats,
	})
}

func handlePQSchemes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"default":         nil,
		"schemes":         pqSchemes,
		"not_implemented": pqSchemesNotImplemented,
		"implemented":     []string{"Ed25519 (not post-quantum)", "Kyber512 KEM (key encapsulation, not signatures)"},
		"note":            "no PQ signature scheme in the Go sidecar; Rust-side ML-DSA-44 (hybrid tx v4, off by default) is separate",
	})
}

type mempoolSubmitRequest struct {
	TxHash      string `json:"tx_hash"`
	From        string `json:"from"`
	To          string `json:"to"`
	Value       uint64 `json:"value"`
	GasPrice    uint64 `json:"gas_price"`
	GasLimit    uint64 `json:"gas_limit"`
	Nonce       uint64 `json:"nonce"`
	Data        string `json:"data"`
	PubKey      string `json:"pub_key"`
	Signature   string `json:"signature"`
	SigAlg      string `json:"sig_alg"`
	Replaceable bool   `json:"replaceable"`
}

func decodeHexField(field string) ([]byte, error) {
	if field == "" {
		return nil, nil
	}
	trimmed := strings.TrimPrefix(field, "0x")
	if trimmed == "" {
		return nil, nil
	}
	return hex.DecodeString(trimmed)
}

func (s *EventStore) addObservedMempoolTx(tx *mempool.PendingTransaction) (bool, string) {
	s.mempoolMu.Lock()
	defer s.mempoolMu.Unlock()
	return s.mempool.AddTransaction(tx)
}

func (s *EventStore) handleMempoolSubmit(w http.ResponseWriter, r *http.Request) {
	if s.mempool == nil {
		http.Error(w, "mempool not configured", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req mempoolSubmitRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	data, err := decodeHexField(req.Data)
	if err != nil {
		http.Error(w, "invalid data hex", http.StatusBadRequest)
		return
	}
	pubKey, err := decodeHexField(req.PubKey)
	if err != nil {
		http.Error(w, "invalid pub_key hex", http.StatusBadRequest)
		return
	}
	sig, err := decodeHexField(req.Signature)
	if err != nil {
		http.Error(w, "invalid signature hex", http.StatusBadRequest)
		return
	}

	tx := &mempool.PendingTransaction{
		TxHash:      req.TxHash,
		From:        req.From,
		To:          req.To,
		Value:       req.Value,
		GasPrice:    req.GasPrice,
		GasLimit:    req.GasLimit,
		Nonce:       req.Nonce,
		Data:        data,
		PubKey:      pubKey,
		Signature:   sig,
		SigAlg:      req.SigAlg,
		Timestamp:   time.Now(),
		Replaceable: req.Replaceable,
	}

	ok, reason := s.addObservedMempoolTx(tx)
	writeJSON(w, map[string]any{
		"ok":     ok,
		"reason": reason,
		"hash":   tx.TxHash,
	})
}

func main() {
	fmt.Printf(banner, version)
	fmt.Println()
	log.Println("🚀 ZaraX Go sidecar starting (event receiver)...")

	cfg, err := loadSidecarConfig(os.Getenv)
	if err != nil {
		log.Fatalf("sidecar config: %v", err)
	}

	store := &EventStore{}
	store.db, err = initDB(cfg.dbURL)
	if err != nil {
		log.Fatalf("sidecar mirror database: %v", err)
	}
	rustRPC := getEnv("RUST_RPC_URL", defaultRustRPC)
	logPath := getEnv("NUSA_GO_EVENT_LOG", "./go-events.jsonl")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("failed to open event log: %v", err)
	}
	store.logFile = logFile
	store.logPath = logPath
	store.rustRPC = rustRPC
	store.idemMap = make(map[string]idemEntry)
	store.mempool = mempool.NewMempoolWithNonceProvider(mempool.NewRustRPCNonceProvider(rustRPC))
	store.modules = newModuleRegistry(store)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/events/block_produced", requireEventAuth(cfg.eventToken, store.handleBlock))
	mux.HandleFunc("/v1/events/tx_applied", requireEventAuth(cfg.eventToken, store.handleTx))
	mux.HandleFunc("/v1/status", store.handleStatus)
	mux.HandleFunc("/v1/blocks/latest", store.handleLatestBlock)
	mux.HandleFunc("/v1/blocks", store.handleListBlocks)
	mux.HandleFunc("/v1/blocks/", store.handleGetBlock)
	mux.HandleFunc("/v1/tx/", store.handleGetTx)
	mux.HandleFunc("/v1/tx", store.handleListTxs)
	mux.HandleFunc("/v1/tx/latest", store.handleLatestTxs)
	mux.HandleFunc("/v1/mempool", store.handleMempool)
	mux.HandleFunc("/v1/mempool/submit", requireEventAuth(cfg.eventToken, store.handleMempoolSubmit))
	mux.HandleFunc("/v1/crypto/schemes", handlePQSchemes)
	mux.HandleFunc("/v1/modules", store.modules.handleModules)
	mux.HandleFunc("/v1/modules/", store.modules.handleModules)
	mux.HandleFunc("/v1/log_path", func(w http.ResponseWriter, _ *http.Request) {
		store.mu.RLock()
		defer store.mu.RUnlock()
		writeJSON(w, map[string]any{
			"ok":      true,
			"logPath": store.logPath,
		})
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		store.mu.RLock()
		defer store.mu.RUnlock()
		writeJSON(w, map[string]any{
			"status":    "healthy",
			"lastBlock": store.LastBlock,
			"txTotal":   store.TxTotal,
		})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		store.mu.RLock()
		lastHeight := uint64(0)
		if store.LastBlock != nil {
			lastHeight = store.LastBlock.Height
		}
		txTotal := store.TxTotal
		store.mu.RUnlock()
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "# HELP nusa_go_last_block_height Last block height observed by Go core\n")
		fmt.Fprintf(w, "# TYPE nusa_go_last_block_height gauge\n")
		fmt.Fprintf(w, "nusa_go_last_block_height %d\n\n", lastHeight)
		fmt.Fprintf(w, "# HELP nusa_go_tx_total Total tx events received by Go core\n")
		fmt.Fprintf(w, "# TYPE nusa_go_tx_total counter\n")
		fmt.Fprintf(w, "nusa_go_tx_total %d\n", txTotal)

		mempoolStats, seenSize := store.observedMempoolStats()
		fmt.Fprintf(w, "\n# HELP nusa_go_mempool_size Pending tx count in Go mempool\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_size gauge\n")
		fmt.Fprintf(w, "nusa_go_mempool_size %d\n", statsUint(mempoolStats, "pending_txs"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_total_received Total tx submitted to Go mempool\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_total_received counter\n")
		fmt.Fprintf(w, "nusa_go_mempool_total_received %d\n", statsUint(mempoolStats, "total_received"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_total_dropped Total tx dropped by Go mempool\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_total_dropped counter\n")
		fmt.Fprintf(w, "nusa_go_mempool_total_dropped %d\n", statsUint(mempoolStats, "total_dropped"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_total_replaced Total tx replaced via RBF in Go mempool\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_total_replaced counter\n")
		fmt.Fprintf(w, "nusa_go_mempool_total_replaced %d\n", statsUint(mempoolStats, "total_replaced"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_utilization Mempool utilization percentage\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_utilization gauge\n")
		fmt.Fprintf(w, "nusa_go_mempool_utilization %.2f\n", statsFloat(mempoolStats, "utilization"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_avg_gas_price Average gas price in mempool\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_avg_gas_price gauge\n")
		fmt.Fprintf(w, "nusa_go_mempool_avg_gas_price %d\n", statsUint(mempoolStats, "avg_gas_price"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_min_gas_price Minimum gas price enforced by mempool\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_min_gas_price gauge\n")
		fmt.Fprintf(w, "nusa_go_mempool_min_gas_price %d\n", statsUint(mempoolStats, "min_gas_price"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_blacklisted Addresses blacklisted by spam filter\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_blacklisted gauge\n")
		fmt.Fprintf(w, "nusa_go_mempool_blacklisted %d\n", statsUint(mempoolStats, "blacklisted"))
		fmt.Fprintf(w, "# HELP nusa_go_mempool_seen_cache Recent tx hashes cached for dedup\n")
		fmt.Fprintf(w, "# TYPE nusa_go_mempool_seen_cache gauge\n")
		fmt.Fprintf(w, "nusa_go_mempool_seen_cache %d\n", seenSize)
	})

	server := &http.Server{
		Addr:              net.JoinHostPort(cfg.bindAddr, cfg.port),
		Handler:           withCORS(cfg.corsOrigins, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	go func() {
		authState := "event auth token required"
		if cfg.eventToken == "" {
			authState = "no event token (no DB; localhost bind is the boundary)"
		}
		log.Printf("📡 Go sidecar listening on http://%s:%s (%s)", cfg.bindAddr, cfg.port, authState)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("🛑 Shutting down Go sidecar...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
	if store.logFile != nil {
		_ = store.logFile.Close()
	}
	if store.db != nil {
		_ = store.db.Close()
	}
}

func writeJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
	}
}

func statsUint(stats map[string]interface{}, key string) uint64 {
	if stats == nil {
		return 0
	}
	switch v := stats[key].(type) {
	case uint64:
		return v
	case int:
		return uint64(v)
	case int64:
		return uint64(v)
	case float64:
		return uint64(v)
	default:
		return 0
	}
}

func statsFloat(stats map[string]interface{}, key string) float64 {
	if stats == nil {
		return 0
	}
	switch v := stats[key].(type) {
	case float64:
		return v
	case uint64:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	default:
		return 0
	}
}

// withCORS echoes Access-Control-Allow-Origin only for origins on
// the explicit allowlist (NUSA_GO_CORS_ORIGINS). Default: no CORS
// headers at all. "*" is rejected in loadSidecarConfig.
func withCORS(allowedOrigins []string, next http.Handler) http.Handler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, origin := range allowedOrigins {
		allowed[origin] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Zarax-Event-Token")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parsePage(r *http.Request) int {
	page := 1
	if pageStr := r.URL.Query().Get("page"); pageStr != "" {
		if parsed, err := strconv.Atoi(pageStr); err == nil && parsed > 0 {
			page = parsed
		}
	}
	return page
}

func parseLimit(r *http.Request) int {
	limit := 20
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if parsed, err := strconv.Atoi(limitStr); err == nil && parsed > 0 {
			if parsed > 100 {
				parsed = 100
			}
			limit = parsed
		}
	}
	return limit
}

func (s *EventStore) appendLog(eventType string, payload any) {
	// Dedicated mutex: the old RLock let concurrent appends
	// interleave partial JSON lines in the event log (batch 50).
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logFile == nil {
		return
	}
	wrapped := map[string]any{
		"type": eventType,
		"ts":   time.Now().Unix(),
		"data": payload,
	}
	line, err := json.Marshal(wrapped)
	if err != nil {
		return
	}
	_, _ = s.logFile.Write(append(line, '\n'))
}

type idemResult int

const (
	idemClaimed idemResult = iota
	idemDeduped
	idemConflict
	idemInvalid
	idemRejected
)

// The cache is process-local and time-bounded, not proof of a durable
// mirror write. Bind the key to the validated typed payload so a different
// observation cannot be acknowledged as an identical retry.
type idemEntry struct {
	seenAt time.Time
	digest [sha256.Size]byte
}

const (
	maxIdempotencyKeyLen = 128
	maxIdempotencyKeys   = 10000
	idempotencyTTL       = 10 * time.Minute
)

// claimIdempotency records the Idempotency-Key (scoped to the
// endpoint path, so a block key cannot dedupe a tx) and reports
// whether this request is the first, an equivalent retry within the TTL,
// a conflicting payload, or rejected (bounded memory).
// Callers claim only after validating the typed event. Its stable struct
// encoding ignores harmless changes to JSON whitespace/member order.
func (s *EventStore) claimIdempotency(r *http.Request, event any) idemResult {
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		return idemClaimed
	}
	if len(key) > maxIdempotencyKeyLen {
		return idemRejected
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return idemInvalid
	}
	fingerprint := sha256.Sum256(encoded)
	scoped := r.URL.Path + "\x00" + key
	now := time.Now()
	s.idemMu.Lock()
	defer s.idemMu.Unlock()
	if s.idemMap == nil {
		s.idemMap = make(map[string]idemEntry)
	}
	if entry, exists := s.idemMap[scoped]; exists && now.Sub(entry.seenAt) < idempotencyTTL {
		if entry.digest != fingerprint {
			return idemConflict
		}
		return idemDeduped
	}
	if len(s.idemMap) >= maxIdempotencyKeys {
		for k, v := range s.idemMap {
			if now.Sub(v.seenAt) >= idempotencyTTL {
				delete(s.idemMap, k)
			}
		}
		if len(s.idemMap) >= maxIdempotencyKeys {
			return idemRejected
		}
	}
	s.idemMap[scoped] = idemEntry{seenAt: now, digest: fingerprint}
	return idemClaimed
}

func (s *EventStore) persistBlock(event BlockProducedEvent) {
	if s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO zarax_sidecar_events.blocks (height, hash, prev_hash, ts, tx_count)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (height)
		DO UPDATE SET hash=EXCLUDED.hash, prev_hash=EXCLUDED.prev_hash, ts=EXCLUDED.ts, tx_count=EXCLUDED.tx_count
	`, int64(event.Height), event.Hash, event.PrevHash, event.Timestamp, int(event.TxCount))
	if err != nil {
		log.Printf("db insert block failed: %v", err)
	}
}

func (s *EventStore) persistTx(event TxAppliedEvent) {
	if s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO zarax_sidecar_events.transactions (hash, height, from_addr, to_addr, amount, fee, sequence, status, ts)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (hash)
		DO UPDATE SET height=EXCLUDED.height, from_addr=EXCLUDED.from_addr, to_addr=EXCLUDED.to_addr,
			amount=EXCLUDED.amount, fee=EXCLUDED.fee, sequence=EXCLUDED.sequence, status=EXCLUDED.status, ts=EXCLUDED.ts
	`, event.Hash, int64(event.Height), event.From, event.To, event.Amount, event.Fee, int64(event.Sequence), event.Status, event.TS)
	if err != nil {
		log.Printf("db insert tx failed: %v", err)
	}
}

// The schema name is hardcoded and every read/write query is qualified.
// Refuse a populated ledger/legacy mirror database instead of migrating or
// modifying it in place. Operators must provision an independent database
// and a dedicated least-privilege role; never copy a Rust node's DSN.
func initDB(dsn string) (*sql.DB, error) {
	if dsn == "" {
		log.Println("NUSA_GO_DATABASE_URL not set; sidecar mirror persistence disabled")
		return nil, nil
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("could not open configured mirror database")
	}
	// Do not log raw driver errors, which can contain connection details.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready := false
	defer func() {
		if !ready {
			_ = db.Close()
		}
	}()
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("could not connect to configured mirror database")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("could not begin mirror schema initialization")
	}
	defer tx.Rollback()
	var foreignLedger bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname <> 'zarax_sidecar_events'
			  AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
			  AND c.relname IN ('blocks', 'transactions', 'accounts', 'block_data', 'consensus_wal')
		)
	`).Scan(&foreignLedger); err != nil {
		return nil, fmt.Errorf("could not verify mirror database isolation")
	}
	if foreignLedger {
		return nil, fmt.Errorf("database contains ledger or legacy mirror relations outside the dedicated schema; use a new independent sidecar database")
	}
	schema := []string{
		`CREATE SCHEMA IF NOT EXISTS zarax_sidecar_events`,
		`CREATE TABLE IF NOT EXISTS zarax_sidecar_events.blocks (
			height BIGINT PRIMARY KEY,
			hash TEXT NOT NULL,
			prev_hash TEXT NOT NULL,
			ts BIGINT NOT NULL,
			tx_count INT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS zarax_sidecar_events.transactions (
			hash TEXT PRIMARY KEY,
			height BIGINT NOT NULL,
			from_addr TEXT NOT NULL,
			to_addr TEXT NOT NULL,
			amount NUMERIC(78,0) NOT NULL,
			fee NUMERIC(78,0) NOT NULL,
			sequence BIGINT NOT NULL,
			status TEXT NOT NULL,
			ts BIGINT NOT NULL
		)`,
	}
	for _, stmt := range schema {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return nil, fmt.Errorf("could not initialize dedicated mirror schema")
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("could not commit mirror schema initialization")
	}
	ready = true
	log.Println("Go sidecar mirror persistence enabled (non-authoritative)")
	return db, nil
}

type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   any             `json:"error"`
}

func fetchRustMempool(rustRPC string) (uint64, error) {
	// Do not send a scoped Rust RPC key through an inherited proxy.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: transport,
		// Keep the API key and observation bound to the configured Rust RPC.
		// Refuse redirects, including same-host redirect chains.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// This observation creates a short-lived client and owns its transport.
	defer client.CloseIdleConnections()
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "nusa_getMempoolSize",
		"params":  []any{},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, rustRPC, strings.NewReader(string(body)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if key := os.Getenv("RPC_API_KEY"); key != "" {
		req.Header.Set("x-api-key", key)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("rust rpc status %d", resp.StatusCode)
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return 0, fmt.Errorf("rust rpc response encoding unsupported")
	}
	const maxResponse = 64 << 10
	if resp.ContentLength > maxResponse {
		return 0, fmt.Errorf("rust rpc response too large")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return 0, err
	}
	if len(raw) > maxResponse {
		return 0, fmt.Errorf("rust rpc response too large")
	}
	var decoded rpcResponse
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil {
		return 0, err
	}
	if decoded.Version != "2.0" || string(decoded.ID) != "1" {
		return 0, fmt.Errorf("rust rpc response identity mismatch")
	}
	if len(decoded.Result) == 0 || string(decoded.Result) == "null" {
		return 0, fmt.Errorf("rust rpc response missing mempool size")
	}
	if decoded.Error != nil {
		return 0, fmt.Errorf("rpc error")
	}
	var sizeStr string
	if err := json.Unmarshal(decoded.Result, &sizeStr); err == nil {
		if val, err := strconv.ParseUint(sizeStr, 10, 64); err == nil {
			return val, nil
		}
	}
	var sizeNum uint64
	if err := json.Unmarshal(decoded.Result, &sizeNum); err == nil {
		return sizeNum, nil
	}
	return 0, fmt.Errorf("unexpected result")
}

// The optional observer mirror uses PostgreSQL BIGINT for height/sequence
// and INT for included transaction counts. Reject unrepresentable events
// consistently even when the mirror is disabled; never wrap uint64 to int64.
const maxMirrorInt64 = uint64(1<<63 - 1)
const maxMirrorInt32 = uint64(1<<31 - 1)
const maxNativeRaw = "340282366920938463463374607431768211455"

func validObservedText(v string) bool {
	return len(v) > 0 && len(v) <= maxObservedBlockHashBytes && !strings.ContainsRune(v, '\x00')
}

// Rust emits u128 raw integer units using to_string(). Do not let a
// database round a fractional value or accept a special numeric value.
func validNativeRawUnits(v string) bool {
	if len(v) == 0 || len(v) > len(maxNativeRaw) || (len(v) > 1 && v[0] == '0') {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return len(v) < len(maxNativeRaw) || v <= maxNativeRaw
}

func validateBlockEvent(event *BlockProducedEvent) error {
	if event.Height == 0 || event.Height > maxMirrorInt64 {
		return fmt.Errorf("invalid height")
	}
	if !validObservedText(event.Hash) || !validObservedText(event.PrevHash) {
		return fmt.Errorf("invalid observed block hash")
	}
	// The single-node Rust producer includes successful transactions
	// only. Failed attempts have receipts but are not in tx_count.
	// A block with zero included transactions and failed attempts is valid.
	if uint64(event.TxCount) > maxMirrorInt32 || event.Successful < 0 || event.Failed < 0 ||
		uint64(event.Successful) != uint64(event.TxCount) || uint64(event.Failed) > maxMirrorInt32 {
		return fmt.Errorf("tx_count mismatch")
	}
	return nil
}

func validateTxEvent(event *TxAppliedEvent) error {
	if event.Height == 0 || event.Height > maxMirrorInt64 || event.Sequence > maxMirrorInt64 {
		return fmt.Errorf("invalid tx height or sequence")
	}
	if !validObservedText(event.Hash) || !validObservedText(event.From) || !validObservedText(event.To) {
		return fmt.Errorf("invalid tx fields")
	}
	if !validNativeRawUnits(event.Amount) || !validNativeRawUnits(event.Fee) {
		return fmt.Errorf("invalid amount/fee raw units")
	}
	if event.Status != "success" && event.Status != "failed" {
		return fmt.Errorf("invalid status")
	}
	return nil
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}
