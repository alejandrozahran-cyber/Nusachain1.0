package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/mempool"
)

func TestObserverRetentionBoundDescending(t *testing.T) {
	store := &EventStore{}
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prev)
	// Disposable observer-only inputs, not finalized chain or network traffic.
	for height := uint64(3 * maxStoredHeaders); height >= 2*maxStoredHeaders; height-- {
		body := fmt.Sprintf(`{"height":%d,"hash":"fixture-h","prev_hash":"fixture-p","ts":1,"tx_count":0}`, height)
		rec := httptest.NewRecorder()
		store.handleBlock(rec, httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("fixture rejected: %d", rec.Code)
		}
	}
	if count := len(store.headers); count > maxStoredHeaders {
		t.Fatalf("observed header retention exceeded cap: %d > %d", count, maxStoredHeaders)
	}
	if _, found := store.headers[uint64(3*maxStoredHeaders)]; !found {
		t.Fatal("highest observed header unexpectedly removed")
	}
	if _, found := store.headers[uint64(2*maxStoredHeaders)]; found {
		t.Fatal("oldest out-of-window observation must not be retained")
	}
	if _, found := store.headers[uint64(2*maxStoredHeaders+1)]; !found {
		t.Fatal("in-window late observation was not retained")
	}

	// Sequential eviction and then a huge sparse gap are both bounded.
	post := func(height uint64) {
		body := fmt.Sprintf(`{"height":%d,"hash":"fixture-h","prev_hash":"fixture-p","ts":1,"tx_count":0}`, height)
		rec := httptest.NewRecorder()
		store.handleBlock(rec, httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("fixture rejected: %d", rec.Code)
		}
	}
	post(uint64(3*maxStoredHeaders + 1))
	if _, found := store.headers[uint64(2*maxStoredHeaders+1)]; found || len(store.headers) != maxStoredHeaders {
		t.Fatal("sequential advance did not evict exactly the oldest retained height")
	}
	post(1_000_000)
	if len(store.headers) != 1 || store.headers[1_000_000].Height != 1_000_000 {
		t.Fatal("sparse high-water jump did not evict stale window")
	}
	post(2)
	if len(store.headers) != 1 {
		t.Fatal("out-of-window late event expanded a sparse window")
	}
}

func TestObserverMempoolConcurrentSubmitAndStats(t *testing.T) {
	// A synthetic loopback read of the Rust mempool count. All Go
	// submissions are deliberately invalid local simulator inputs.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":"0"}`)
	}))
	defer fake.Close()
	store := &EventStore{mempool: mempool.NewMempool(), rustRPC: fake.URL}
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(3)
	for writer := 0; writer < 2; writer++ {
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < 175; i++ {
				body := fmt.Sprintf(`{"from":"fixture-%d","to":"fixture-peer","nonce":%d,"gas_price":0,"gas_limit":21000}`, id, i)
				store.handleMempoolSubmit(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/mempool/submit", strings.NewReader(body)))
			}
		}(writer)
	}
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 350; i++ {
			store.handleMempool(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/mempool", nil))
		}
	}()
	close(start)
	wg.Wait()
	stats, _ := store.observedMempoolStats()
	if stats["total_received"] != uint64(350) {
		t.Fatalf("lost simulator submission accounting: %v", stats["total_received"])
	}
}

func TestObserverHeaderFieldSizeBound(t *testing.T) {
	store := &EventStore{}
	body := fmt.Sprintf(`{"height":1,"hash":"%s","prev_hash":"fixture","ts":1,"tx_count":0}`, strings.Repeat("x", maxObservedBlockHashBytes+1))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "corrected-retry")
	store.handleBlock(rec, req)
	if rec.Code != http.StatusBadRequest || len(store.headers) != 0 {
		t.Fatal("oversized hash must fail before retention")
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(`{"height":1,"hash":"fixture-h","prev_hash":"fixture-p","ts":1,"tx_count":0}`))
	req.Header.Set("Idempotency-Key", "corrected-retry")
	store.handleBlock(rec, req)
	if rec.Code != http.StatusOK || len(store.headers) != 1 || strings.Contains(rec.Body.String(), "deduped") {
		t.Fatal("valid corrected event must not be deduped")
	}
}

func TestObserverUnauthenticatedNonloopbackBindRefused(t *testing.T) {
	for _, addr := range []string{"0.0.0.0", "192.0.2.10", "::", "observer.invalid", "localhost"} {
		t.Run(addr, func(t *testing.T) {
			_, err := loadSidecarConfig(getenvFrom(map[string]string{"NUSA_GO_BIND_ADDR": addr}))
			if err == nil {
				t.Fatal("non-loopback observer bind without an event token accepted")
			}
		})
	}
}

func TestObserverLoopbackAndAuthenticatedBindsRemainValid(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "127.0.0.2", "::1", "[::1]"} {
		cfg, err := loadSidecarConfig(getenvFrom(map[string]string{"NUSA_GO_BIND_ADDR": addr}))
		if err != nil || cfg.eventToken != "" {
			t.Fatalf("loopback no-token fixture refused: %q %v", addr, err)
		}
	}
	for _, addr := range []string{"0.0.0.0", "::", "192.0.2.10"} {
		cfg, err := loadSidecarConfig(getenvFrom(map[string]string{
			"NUSA_GO_BIND_ADDR": addr, "NUSA_GO_EVENT_TOKEN": "fixture-event-token",
		}))
		if err != nil || cfg.eventToken == "" {
			t.Fatalf("authenticated bind fixture refused: %q %v", addr, err)
		}
	}
}
