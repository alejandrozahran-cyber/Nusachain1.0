package main

// Mock-node tests for the batch-10 indexer: sync, serving from the
// index with the node down, reorg rollback (longer and shorter fork),
// restart persistence (incl. torn tail + corrupt log), RPC failure /
// fail-closed behaviour, backoff, and the polling loop.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockBlock struct {
	hash string
	prev string
	ts   int64
	txs  []Tx
	ops  []ModuleOp
}

type mockNode struct {
	mu            sync.Mutex
	blocks        []mockBlock
	fail          bool // every request 500s
	detailMissing bool // /explorer/block/* 404 plain (old node)
	txCountLie    bool // header tx_count != detail txs
}

func (m *mockNode) setChain(blocks []mockBlock) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blocks = blocks
}

func (m *mockNode) setFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = fail
}

// makeChain builds heights 0..tip with hashes "<prefix><height>"; each
// non-genesis block carries one tx 0x<prefix>tx<height> nusa1a->nusa1b,
// and block 1 also a module op signed by nusa1a.
func makeChain(prefix string, tip int) []mockBlock {
	blocks := []mockBlock{{hash: prefix + "0", prev: "0x0", ts: 0}}
	for h := 1; h <= tip; h++ {
		b := mockBlock{
			hash: fmt.Sprintf("%s%d", prefix, h),
			prev: fmt.Sprintf("%s%d", prefix, h-1),
			ts:   int64(1000 + h*10),
			txs: []Tx{{
				Hash: fmt.Sprintf("0x%stx%d", prefix, h), From: "nusa1a", To: "nusa1b",
				Amount: "5", Fee: "1", Sequence: uint64(h - 1), Status: "success",
			}},
		}
		if h == 1 {
			yes := true
			b.ops = []ModuleOp{{OpID: "0xop1", Path: "/token/transfer", Signer: "nusa1a", Success: &yes}}
		}
		blocks = append(blocks, b)
	}
	return blocks
}

func (m *mockNode) header(b mockBlock, height int) map[string]interface{} {
	txCount := len(b.txs)
	if m.txCountLie {
		txCount++
	}
	return map[string]interface{}{
		"height": height, "hash": b.hash, "prev_hash": b.prev,
		"ts": b.ts, "tx_count": txCount,
	}
}

func (m *mockNode) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.fail {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/explorer/block/") {
			if m.detailMissing {
				http.NotFound(w, r)
				return
			}
			h, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/explorer/block/"))
			if err != nil || h < 0 || h >= len(m.blocks) {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "block not found"})
				return
			}
			b := m.blocks[h]
			txs := b.txs
			if txs == nil {
				txs = []Tx{}
			}
			ops := b.ops
			if ops == nil {
				ops = []ModuleOp{}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"height": h, "hash": b.hash, "prev_hash": b.prev, "timestamp": b.ts,
				"txs": txs, "module_ops": ops,
			})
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
			if len(m.blocks) > 0 {
				result = m.header(m.blocks[len(m.blocks)-1], len(m.blocks)-1)
			}
		case "nusa_getBlock":
			h := int(req.Params[0].(float64))
			if h >= 0 && h < len(m.blocks) {
				result = m.header(m.blocks[h], h)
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
			result = "3"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "result": result, "id": 1})
	})
}

func newIndexedServer(t *testing.T, nodeURL string) (*server, *indexStore, *indexer, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := openIndexStore(dir)
	if err != nil {
		t.Fatalf("openIndexStore: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	rpc := newRPCClient(nodeURL, "")
	ix := newIndexer(rpc, store, 10*time.Millisecond, 80*time.Millisecond, 500, 0)
	return &server{rpc: rpc, index: store, indexer: ix}, store, ix, dir
}

func get(t *testing.T, s *server, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	cors(s.routes()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.String()
}

func mustSync(t *testing.T, ix *indexer) {
	t.Helper()
	if _, err := ix.syncOnce(context.Background()); err != nil {
		t.Fatalf("syncOnce: %v", err)
	}
}

func TestIndexerSyncAndServeFromIndexNodeDown(t *testing.T) {
	node := &mockNode{blocks: makeChain("a", 3)}
	srv := httptest.NewServer(node.handler())
	s, store, ix, _ := newIndexedServer(t, srv.URL)

	// Before any sync: fail-closed 503, never a fake empty chain.
	if code, body := get(t, s, "/api/status"); code != 503 || !strings.Contains(body, "not yet synced") {
		t.Fatalf("pre-sync status = %d %s, want 503 not yet synced", code, body)
	}
	if code, body := get(t, s, "/api/stats"); code != 200 || !strings.Contains(body, `"indexed":false`) {
		t.Fatalf("pre-sync stats = %d %s", code, body)
	}

	mustSync(t, ix)
	if stats := store.Stats(); !stats.Indexed || stats.TipHeight != 3 || stats.TxCount != 3 ||
		stats.ModuleOpCount != 1 || stats.TotalFees != "3" || stats.AddressCount != 2 {
		t.Fatalf("stats after sync: %+v", stats)
	}
	// Idempotent re-sync.
	mustSync(t, ix)
	if stats := store.Stats(); stats.BlockCount != 4 {
		t.Fatalf("block count after re-sync = %d, want 4", stats.BlockCount)
	}

	// Node dies: index endpoints keep serving (history balance null).
	srv.Close()
	cases := []struct {
		path string
		code int
		want string
	}{
		{"/api/status", 200, `"tip_height":3`},
		{"/api/status", 200, `"tip_hash":"a3"`},
		{"/api/blocks?limit=2", 200, `"hash":"a3"`},
		{"/api/blocks/2", 200, `"prev_hash":"a1"`},
		{"/api/blocks/1/txs", 200, `"hash":"0xatx1"`},
		{"/api/blocks/1/txs", 200, `"op_id":"0xop1"`},
		{"/api/blocks/0/txs", 200, `"txs":[]`},
		{"/api/tx/0xatx2", 200, `"height":2`},
		{"/api/tx/0xmissing", 404, "not found in index"},
		{"/api/blocks/99", 404, "not in index"},
		{"/api/address/nusa1a/txs", 200, `"count":3`},
		{"/api/address/nusa1b/txs?limit=1", 200, `"count":1`},
		{"/api/address/nusa1a/history", 200, `"kind":"module_op"`},
		{"/api/address/nusa1a/history", 200, `"balance":null`},
		{"/api/address/nusa1a/history", 200, "balance_error"},
		{"/api/stats", 200, `"tx_count":3`},
		{"/api/stats", 200, `"total_fees":"3"`},
		{"/health", 200, `"indexed_tip_height":3`},
	}
	for _, tc := range cases {
		code, body := get(t, s, tc.path)
		if code != tc.code || !strings.Contains(body, tc.want) {
			t.Errorf("GET %s = %d %s, want %d containing %q", tc.path, code, body, tc.code, tc.want)
		}
	}
	// Newest-first ordering for blocks and address txs.
	_, body := get(t, s, "/api/blocks?limit=4")
	if strings.Index(body, `"hash":"a3"`) > strings.Index(body, `"hash":"a0"`) {
		t.Errorf("blocks not newest-first: %s", body)
	}
	_, body = get(t, s, "/api/address/nusa1a/txs")
	if strings.Index(body, "0xatx3") > strings.Index(body, "0xatx1") {
		t.Errorf("address txs not newest-first: %s", body)
	}
}

func TestIndexerReorgRollbackAndReindex(t *testing.T) {
	node := &mockNode{blocks: makeChain("a", 3)}
	srv := httptest.NewServer(node.handler())
	defer srv.Close()
	s, store, ix, dir := newIndexedServer(t, srv.URL)
	mustSync(t, ix)

	// Fork replaces heights 2..3 and extends to 4 (ancestor = a1).
	fork := makeChain("a", 1)
	fork = append(fork,
		mockBlock{hash: "b2", prev: "a1", ts: 2000, txs: []Tx{
			{Hash: "0xbtx2", From: "nusa1c", To: "nusa1b", Amount: "7", Fee: "2", Status: "success"}}},
		mockBlock{hash: "b3", prev: "b2", ts: 2010},
		mockBlock{hash: "b4", prev: "b3", ts: 2020, txs: []Tx{
			{Hash: "0xbtx4", From: "nusa1b", To: "nusa1c", Amount: "1", Fee: "1", Status: "success"}}},
	)
	node.setChain(fork)
	mustSync(t, ix)

	stats := store.Stats()
	if stats.TipHeight != 4 || stats.TipHash != "b4" || stats.TxCount != 3 {
		t.Fatalf("after reorg stats: %+v", stats)
	}
	if st := ix.status(); st.ReorgCount != 1 || st.BlocksDropped != 2 {
		t.Fatalf("reorg counters: %+v", st)
	}
	if code, _ := get(t, s, "/api/tx/0xatx2"); code != 404 {
		t.Errorf("orphaned tx 0xatx2 status = %d, want 404", code)
	}
	if code, body := get(t, s, "/api/tx/0xbtx2"); code != 200 || !strings.Contains(body, `"height":2`) {
		t.Errorf("fork tx = %d %s", code, body)
	}
	if code, body := get(t, s, "/api/address/nusa1a/txs"); code != 200 || !strings.Contains(body, `"count":1`) {
		t.Errorf("nusa1a txs after reorg = %d %s, want only block-1 tx", code, body)
	}

	// Rollback survives restart (persisted marker replays).
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openIndexStore(dir)
	if err != nil {
		t.Fatalf("reopen after reorg: %v", err)
	}
	defer reopened.Close()
	if stats := reopened.Stats(); stats.TipHash != "b4" || stats.TxCount != 3 {
		t.Fatalf("reopened stats: %+v", stats)
	}
	if _, ok := reopened.Tx("0xatx3"); ok {
		t.Fatal("orphaned tx present after restart")
	}

	// Node tip moves backwards onto the common chain (shorter fork):
	// index must roll back to the node tip, not keep the longer chain.
	s2 := &server{rpc: s.rpc, index: reopened}
	ix2 := newIndexer(s.rpc, reopened, 10*time.Millisecond, 80*time.Millisecond, 500, 0)
	s2.indexer = ix2
	node.setChain(makeChain("a", 1))
	mustSync(t, ix2)
	if stats := reopened.Stats(); stats.TipHeight != 1 || stats.TipHash != "a1" || stats.TxCount != 1 {
		t.Fatalf("after shorter-fork rollback: %+v", stats)
	}
	if code, _ := get(t, s2, "/api/blocks/2"); code != 404 {
		t.Errorf("rolled-back block 2 status = %d, want 404", code)
	}
}

func TestIndexerRestartPersistenceAndCorruption(t *testing.T) {
	node := &mockNode{blocks: makeChain("a", 2)}
	srv := httptest.NewServer(node.handler())
	_, store, ix, dir := newIndexedServer(t, srv.URL)
	mustSync(t, ix)
	srv.Close() // restart must not need the node
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := openIndexStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if stats := reopened.Stats(); stats.TipHeight != 2 || stats.TxCount != 2 {
		t.Fatalf("reopened stats: %+v", stats)
	}
	reopened.Close()

	// Torn tail (crash mid-append) is truncated, chain intact.
	f, err := os.OpenFile(filepath.Join(dir, "index.jsonl"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"type":"block","block":{"height":3,"ha`); err != nil {
		t.Fatal(err)
	}
	f.Close()
	reopened, err = openIndexStore(dir)
	if err != nil {
		t.Fatalf("reopen with torn tail: %v", err)
	}
	if stats := reopened.Stats(); stats.TipHeight != 2 {
		t.Fatalf("torn-tail stats: %+v", stats)
	}
	reopened.Close()

	// Corruption in the middle fails closed.
	raw, err := os.ReadFile(filepath.Join(dir, "index.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	lines[0] = "{corrupt"
	if err := os.WriteFile(filepath.Join(dir, "index.jsonl"), []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openIndexStore(dir); err == nil {
		t.Fatal("corrupt index opened without error")
	}
}

func TestIndexerRPCFailureFailClosedAndBackoff(t *testing.T) {
	node := &mockNode{blocks: makeChain("a", 2), fail: true}
	srv := httptest.NewServer(node.handler())
	defer srv.Close()
	s, store, ix, _ := newIndexedServer(t, srv.URL)

	if _, err := ix.syncOnce(context.Background()); err == nil {
		t.Fatal("sync against failing node succeeded")
	}
	if store.Stats().Indexed {
		t.Fatal("index advanced despite RPC failure")
	}
	if code, body := get(t, s, "/api/status"); code != 503 || !strings.Contains(body, "not yet synced") {
		t.Fatalf("status during outage = %d %s", code, body)
	}
	if code, body := get(t, s, "/health"); code != 503 || !strings.Contains(body, "degraded") {
		t.Fatalf("health during outage = %d %s", code, body)
	}

	// Backoff: interval, 2x, 4x, ... capped at maxBackoff.
	want := []time.Duration{10, 20, 40, 80, 80}
	for i, ms := range want {
		if got := ix.backoffFor(i + 1); got != ms*time.Millisecond {
			t.Errorf("backoffFor(%d) = %s, want %dms", i+1, got, ms)
		}
	}

	// Old node without /explorer/block: refuse to index headers alone.
	node.setFail(false)
	node.mu.Lock()
	node.detailMissing = true
	node.mu.Unlock()
	if _, err := ix.syncOnce(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "explorer") {
		t.Fatalf("sync against old node err = %v, want explorer-endpoint error", err)
	}
	if store.Stats().Indexed {
		t.Fatal("index advanced without tx detail")
	}

	// Header/detail tx_count disagreement: refuse incomplete block.
	node.mu.Lock()
	node.detailMissing = false
	node.txCountLie = true
	node.mu.Unlock()
	if _, err := ix.syncOnce(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "tx_count") {
		t.Fatalf("sync with tx_count lie err = %v", err)
	}
	if store.Stats().Indexed {
		t.Fatal("index advanced on tx_count mismatch")
	}

	// Node recovers: sync succeeds and clears the error.
	node.mu.Lock()
	node.txCountLie = false
	node.mu.Unlock()
	mustSync(t, ix)
	if st := ix.status(); st.LastError != "" || st.LastSuccessAt.IsZero() {
		t.Fatalf("status after recovery: %+v", st)
	}
	if code, body := get(t, s, "/api/stats"); code != 200 || !strings.Contains(body, `"stale":false`) {
		t.Fatalf("stats after recovery = %d %s", code, body)
	}
}

func TestIndexerRunPollsRecoversAndStops(t *testing.T) {
	node := &mockNode{blocks: makeChain("a", 1), fail: true}
	srv := httptest.NewServer(node.handler())
	defer srv.Close()
	_, store, ix, _ := newIndexedServer(t, srv.URL)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ix.Run(ctx); close(done) }()

	// Still failing: no index. Then node recovers and a new block
	// appears; the poller must pick both up without intervention.
	time.Sleep(60 * time.Millisecond)
	if store.Stats().Indexed {
		t.Fatal("indexed while node failing")
	}
	node.setFail(false)
	deadline := time.Now().Add(3 * time.Second)
	for store.Stats().TipHeight != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("poller did not sync after recovery; stats %+v", store.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	node.setChain(makeChain("a", 2))
	for store.Stats().TipHeight != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("poller did not follow new tip; stats %+v", store.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("poller did not stop on context cancel")
	}
}

func TestIndexerStartHeightAndDuplicateTx(t *testing.T) {
	node := &mockNode{blocks: makeChain("a", 3)}
	srv := httptest.NewServer(node.handler())
	defer srv.Close()
	dir := t.TempDir()
	store, err := openIndexStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ix := newIndexer(newRPCClient(srv.URL, ""), store, time.Second, time.Minute, 500, 2)
	mustSync(t, ix)
	if stats := store.Stats(); stats.FirstHeight != 2 || stats.TipHeight != 3 || stats.BlockCount != 2 {
		t.Fatalf("start-height stats: %+v", stats)
	}

	// A block reusing an indexed tx hash is rejected, tip unchanged.
	dup := makeChain("a", 3)
	dup = append(dup, mockBlock{hash: "a4", prev: "a3", ts: 1040, txs: []Tx{
		{Hash: "0xatx3", From: "nusa1a", To: "nusa1b", Amount: "5", Fee: "1", Status: "success"}}})
	node.setChain(dup)
	if _, err := ix.syncOnce(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "already indexed") {
		t.Fatalf("duplicate tx sync err = %v", err)
	}
	if stats := store.Stats(); stats.TipHeight != 3 {
		t.Fatalf("tip moved on duplicate tx: %+v", stats)
	}
}
