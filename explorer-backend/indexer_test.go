package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Fake node JSON-RPC: tip height 1, genesis 0, one tx, fixed balances.
func fakeNode(t *testing.T) *httptest.Server {
	t.Helper()
	blocks := map[float64]map[string]interface{}{
		0: {"height": 0, "hash": "0xgenesis", "prev_hash": "0x0", "ts": 0, "tx_count": 0},
		1: {"height": 1, "hash": "0xtip", "prev_hash": "0xgenesis", "ts": 123, "tx_count": 1},
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Phase-5 node HTTP explorer endpoints.
		switch r.URL.Path {
		case "/explorer/block/1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"height": 1, "hash": "0xtip", "prev_hash": "0xgenesis", "timestamp": 123,
				"txs": []map[string]interface{}{{"hash": "0xabc", "from": "nusa1a",
					"to": "nusa1b", "amount": "5", "fee": "1", "sequence": 0, "status": "success"}},
				"module_ops": []map[string]interface{}{{"op_id": "0xop1",
					"path": "/token/transfer", "signer": "nusa1a", "success": true}},
			})
			return
		case "/explorer/block/0":
			// Null/missing arrays must be normalized to [] by the proxy.
			_, _ = w.Write([]byte(`{"height":0,"hash":"0xgenesis","prev_hash":"0x0","timestamp":0,"txs":null}`))
			return
		case "/explorer/address/nusa1someone/history":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"address": "nusa1someone", "balance": "9499000",
				"history": []map[string]interface{}{
					{"height": 1, "kind": "tx_out", "hash": "0xabc", "amount": "5"},
					{"height": 1, "kind": "module_op", "path": "/token/transfer", "success": true},
				},
			})
			return
		case "/explorer/address/bad/history":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid address"})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/explorer/") {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "block not found"})
			return
		}
		var req struct {
			Method string        `json:"method"`
			Params []interface{} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result interface{}
		switch req.Method {
		case "nusa_getLatestBlock":
			result = blocks[1]
		case "nusa_getBlock":
			result = blocks[req.Params[0].(float64)] // nil -> JSON null
		case "nusa_getTx":
			if req.Params[0] == "0xabc" {
				result = map[string]interface{}{"hash": "0xabc", "height": 1,
					"from": "nusa1a", "to": "nusa1b", "amount": "5", "fee": "1",
					"sequence": 0, "status": "success", "ts": 123}
			}
		case "nusa_getBalance":
			if req.Params[0] == "bad" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": 1, "result": nil,
					"error": map[string]interface{}{"code": -32000, "message": "Invalid address"}})
				return
			}
			result = "9499000"
		case "nusa_getSequence":
			result = "1"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "result": result, "id": 1})
	}))
}

func TestExplorerAPI(t *testing.T) {
	node := fakeNode(t)
	defer node.Close()
	s := &server{rpc: newRPCClient(node.URL, "")}
	handler := cors(s.routes())

	cases := []struct {
		path       string
		wantStatus int
		wantBody   string
	}{
		{"/api/status", 200, `"tip_height":1`},
		{"/api/status", 200, `"tip_hash":"0xtip"`},
		{"/api/blocks?limit=5", 200, `"hash":"0xgenesis"`},
		{"/api/blocks/1", 200, `"prev_hash":"0xgenesis"`},
		{"/api/blocks/99", 404, "not found"},
		{"/api/blocks/xyz", 400, "non-negative integer"},
		{"/api/tx/0xabc", 200, `"amount":"5"`},
		{"/api/tx/0xmissing", 404, "tx not found"},
		{"/api/address/nusa1someone", 200, `"balance":"9499000"`},
		{"/api/address/bad", 400, "Invalid address"},
		// Phase 5 history endpoints.
		{"/api/blocks/1/txs", 200, `"hash":"0xabc"`},
		{"/api/blocks/1/txs", 200, `"op_id":"0xop1"`},
		{"/api/blocks/1/txs", 200, `"success":true`},
		{"/api/blocks/0/txs", 200, `"txs":[]`},
		{"/api/blocks/0/txs", 200, `"module_ops":[]`},
		{"/api/blocks/99/txs", 404, "block not found"},
		{"/api/blocks/xyz/txs", 400, "non-negative integer"},
		{"/api/address/nusa1someone/history", 200, `"kind":"tx_out"`},
		{"/api/address/nusa1someone/history", 200, `"kind":"module_op"`},
		{"/api/address/bad/history", 400, "Invalid address"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.wantStatus {
			t.Errorf("GET %s: status %d, want %d (body %s)", tc.path, rec.Code, tc.wantStatus, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("GET %s: body %s, want substring %q", tc.path, rec.Body, tc.wantBody)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("GET %s: CORS header = %q, want empty (same-origin default, never *)", tc.path, got)
		}
	}
}

// An older node without the phase-5 explorer routes (plain 404, like a
// framework default), a node returning 500, and an unreachable node
// must all degrade to 502 — never crash, never fake history data.
func TestExplorerHistoryDegradation(t *testing.T) {
	oldNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r) // plain-text 404, no JSON error body
	}))
	defer oldNode.Close()
	brokenNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer brokenNode.Close()
	deadNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadNode.URL
	deadNode.Close()

	cases := []struct {
		nodeURL  string
		path     string
		wantBody string
	}{
		{oldNode.URL, "/api/blocks/1/txs", "explorer endpoint missing"},
		{oldNode.URL, "/api/address/nusa1someone/history", "explorer endpoint missing"},
		{brokenNode.URL, "/api/blocks/1/txs", "returned HTTP 500"},
		{deadURL, "/api/blocks/1/txs", "node unreachable"},
		{deadURL, "/api/address/nusa1someone/history", "node unreachable"},
	}
	for _, tc := range cases {
		s := &server{rpc: newRPCClient(tc.nodeURL, "")}
		rec := httptest.NewRecorder()
		cors(s.routes()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusBadGateway {
			t.Errorf("GET %s via %s: status %d, want 502 (body %s)", tc.path, tc.nodeURL, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("GET %s via %s: body %s, want substring %q", tc.path, tc.nodeURL, rec.Body, tc.wantBody)
		}
	}
}

func TestRPCClientForwardsAPIKey(t *testing.T) {
	const apiKey = "test-api-key"
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-api-key"); got != apiKey {
			t.Errorf("x-api-key = %q, want %q", got, apiKey)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "result": "ok", "id": 1,
		})
	}))
	defer node.Close()

	client := newRPCClient(node.URL, apiKey)
	if _, err := client.call("nusa_test", []interface{}{}); err != nil {
		t.Fatalf("call with API key: %v", err)
	}
}

func TestBlockCacheBoundedLRUEviction(t *testing.T) {
	c := newRPCClient("http://127.0.0.1:1", "")
	c.maxBlockCache = 3

	c.mu.Lock()
	c.putCachedBlockLocked(&Block{Height: 1, Hash: "h1"})
	c.putCachedBlockLocked(&Block{Height: 2, Hash: "h2"})
	c.putCachedBlockLocked(&Block{Height: 3, Hash: "h3"})
	// Touch block 1 so block 2 becomes the least-recently-used entry.
	c.blockOrder.MoveToFront(c.blockCache[1])
	// Inserting block 4 must evict only block 2, retaining 1, 3, 4 (never wipe-all).
	c.putCachedBlockLocked(&Block{Height: 4, Hash: "h4"})
	_, has1 := c.blockCache[1]
	_, has2 := c.blockCache[2]
	_, has3 := c.blockCache[3]
	_, has4 := c.blockCache[4]
	cacheLen := len(c.blockCache)
	listLen := c.blockOrder.Len()
	c.mu.Unlock()

	if cacheLen != 3 || listLen != 3 {
		t.Fatalf("cacheLen=%d listLen=%d, want 3", cacheLen, listLen)
	}
	if !has1 || has2 || !has3 || !has4 {
		t.Fatalf("unexpected eviction state: has1=%v has2=%v has3=%v has4=%v", has1, has2, has3, has4)
	}
}

func TestIPRateLimiter(t *testing.T) {
	limiter := newIPRateLimiter(1, 2, 2)
	now := time.Unix(1_700_000_000, 0)
	limiter.nowFn = func() time.Time { return now }

	s := &server{rpc: newRPCClient("http://127.0.0.1:1", "")}
	handler := limiter.middleware(s.routes())

	req := func(ip string) int {
		r := httptest.NewRequest(http.MethodGet, "/health", nil)
		r.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Code
	}

	if code := req("192.0.2.1"); code != http.StatusOK {
		t.Fatalf("first request status=%d, want 200", code)
	}
	if code := req("192.0.2.1"); code != http.StatusOK {
		t.Fatalf("second burst request status=%d, want 200", code)
	}
	if code := req("192.0.2.1"); code != http.StatusTooManyRequests {
		t.Fatalf("third request status=%d, want 429", code)
	}
	// Separate IP has independent bucket.
	if code := req("192.0.2.2"); code != http.StatusOK {
		t.Fatalf("other IP status=%d, want 200", code)
	}
	// Advance clock by 2s -> bucket refills, and adding more unique IPs stays bounded to maxTrackedIPs=2.
	now = now.Add(2 * time.Second)
	if code := req("192.0.2.1"); code != http.StatusOK {
		t.Fatalf("refilled request status=%d, want 200", code)
	}
	_ = req("192.0.2.3")
	limiter.mu.Lock()
	tracked := len(limiter.buckets)
	limiter.mu.Unlock()
	if tracked > 2 {
		t.Fatalf("tracked IP count=%d exceeded maxTrackedIPs=2", tracked)
	}
}

func TestUpstreamContextCancellation(t *testing.T) {
	started := make(chan struct{}, 1)
	done := make(chan struct{})
	slowNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	defer func() {
		close(done)
		slowNode.CloseClientConnections()
		slowNode.Close()
	}()

	s := &server{rpc: newRPCClient(slowNode.URL, "")}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()

	errCh := make(chan error, 1)
	go func() {
		_, err := s.rpc.callCtx(ctx, "nusa_getLatestBlock", []interface{}{})
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(fmt.Sprint(err), "context canceled") {
			t.Fatalf("err = %v, want context canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream RPC did not cancel promptly when request context was canceled")
	}
}

func TestCORSAllowlist(t *testing.T) {
	node := fakeNode(t)
	defer node.Close()
	s := &server{rpc: newRPCClient(node.URL, "")}

	t.Setenv("EXPLORER_CORS_ORIGINS", "https://explorer.example")
	handler := cors(s.routes())

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "https://explorer.example")
	handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://explorer.example" {
		t.Errorf("allowed origin: ACAO = %q, want echoed origin", got)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "https://evil.example")
	handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("disallowed origin: ACAO = %q, want empty", got)
	}
}

func TestRPCRejectsInvalidHTTPAndOversizedResponse(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantError bool
	}{
		{"ok", 200, `{"jsonrpc":"2.0","id":1,"result":"5"}`, false},
		{"explicit null", 200, `{"jsonrpc":"2.0","id":1,"result":null}`, false},
		{"missing", 200, `{}`, true},
		{"non-200", 503, `{"result":"5"}`, true},
		{"oversized", 200, `{"result":"5"}` + strings.Repeat(" ", 4<<20), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer node.Close()
			_, err := newRPCClient(node.URL, "").callCtx(context.Background(), "nusa_getBalance", []interface{}{})
			if (err != nil) != tc.wantError {
				t.Fatalf("error=%v wantError=%v", err, tc.wantError)
			}
		})
	}
}

func TestModuleReadAllowlist(t *testing.T) {
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/bridge/stats" {
			t.Errorf("unexpected upstream route %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"queued":1}`))
	}))
	defer node.Close()
	s := &server{rpc: newRPCClient(node.URL, "")}
	h := cors(s.routes())
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/api/modules/bridge", 200},
		{"GET", "/api/modules/admin", 404},
		{"POST", "/api/modules/bridge", 405},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status {
			t.Errorf("%s %s: got %d want %d", tc.method, tc.path, w.Code, tc.status)
		}
	}
}
