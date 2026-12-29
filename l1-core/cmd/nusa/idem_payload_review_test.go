package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestObserverIdempotencyBindsValidatedPayload(t *testing.T) {
	const block = `{"height":7,"hash":"h7","prev_hash":"h6","ts":1,"tx_count":0,"successful":0,"failed":0}`
	const tx = `{"hash":"tx-1","height":7,"from":"sender","to":"recipient","amount":"1","fee":"1","sequence":0,"status":"success","ts":1}`
	for _, tc := range []struct{ name, path, original, equivalent, conflict string }{
		{"block", "/v1/events/block_produced", block, `{"hash":"h7","height":7,"prev_hash":"h6","ts":1,"tx_count":0,"failed":0,"successful":0}`, strings.Replace(block, `"hash":"h7"`, `"hash":"other"`, 1)},
		{"tx", "/v1/events/tx_applied", tx, `{"height":7,"hash":"tx-1","from":"sender","to":"recipient","amount":"1","fee":"1","sequence":0,"status":"success","ts":1}`, strings.Replace(tx, `"amount":"1"`, `"amount":"2"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &EventStore{}
			handler := s.handleBlock
			if tc.name == "tx" {
				handler = s.handleTx
			}
			post := func(body string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
				req.Header.Set("Idempotency-Key", "fixture-key")
				req.Header.Set("X-Zarax-Event-Token", "fixture-token")
				rec := httptest.NewRecorder()
				requireEventAuth("fixture-token", handler)(rec, req)
				return rec
			}
			if r := post(tc.original); r.Code != http.StatusOK || strings.Contains(r.Body.String(), "deduped") {
				t.Fatalf("original: %d", r.Code)
			}
			if r := post(tc.equivalent); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "deduped") {
				t.Fatalf("equivalent: %d", r.Code)
			}
			r := post(tc.conflict)
			if r.Code != http.StatusConflict || strings.Contains(r.Body.String(), "deduped") {
				t.Fatalf("different payload silently accepted as duplicate: %d %s", r.Code, r.Body.String())
			}
			if tc.name == "block" && (s.LastBlock == nil || s.LastBlock.Hash != "h7" || len(s.headers) != 1) {
				t.Fatal("block mutated")
			}
			if tc.name == "tx" && (s.LastTx == nil || s.LastTx.Amount != "1" || s.TxTotal != 1) {
				t.Fatal("tx mutated")
			}
			if r := post(tc.original); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "deduped") {
				t.Fatalf("original retry after conflict: %d", r.Code)
			}
		})
	}
}

func TestObserverIdempotencyConcurrentConflict(t *testing.T) {
	s := &EventStore{}
	bodies := []string{`{"height":1,"hash":"a","prev_hash":"p","ts":1,"tx_count":0,"successful":0,"failed":0}`, `{"height":1,"hash":"b","prev_hash":"p","ts":1,"tx_count":0,"successful":0,"failed":0}`}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	start := make(chan struct{})
	for _, body := range bodies {
		wg.Add(1)
		go func(body string) {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(body))
			req.Header.Set("Idempotency-Key", "same")
			rec := httptest.NewRecorder()
			s.handleBlock(rec, req)
			codes <- rec.Code
		}(body)
	}
	close(start)
	wg.Wait()
	close(codes)
	count := map[int]int{}
	for status := range codes {
		count[status]++
	}
	if count[http.StatusOK] != 1 || count[http.StatusConflict] != 1 || len(s.headers) != 1 || len(s.idemMap) != 1 {
		t.Fatalf("conflict outcomes=%v", count)
	}
}

func TestObserverIdempotencyScopeExpiryAndBounds(t *testing.T) {
	s := &EventStore{}
	req := func(path, key string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.Header.Set("Idempotency-Key", key)
		return r
	}
	a := req("/v1/events/block_produced", "same")
	b := req("/v1/events/tx_applied", "same")
	block := BlockProducedEvent{Height: 1, Hash: "a"}
	changed := BlockProducedEvent{Height: 1, Hash: "b"}
	if s.claimIdempotency(a, block) != idemClaimed || s.claimIdempotency(b, TxAppliedEvent{Hash: "tx"}) != idemClaimed {
		t.Fatal("dedupe must remain endpoint scoped")
	}
	if s.claimIdempotency(a, changed) != idemConflict {
		t.Fatal("unexpired mismatched body must conflict")
	}
	key := a.URL.Path + "\x00same"
	entry := s.idemMap[key]
	entry.seenAt = time.Now().Add(-idempotencyTTL)
	s.idemMap[key] = entry
	if s.claimIdempotency(a, changed) != idemClaimed || s.claimIdempotency(a, changed) != idemDeduped {
		t.Fatal("expired entry must permit a fresh claim")
	}
	if got := s.claimIdempotency(req(a.URL.Path, ""), changed); got != idemClaimed || len(s.idemMap) != 2 {
		t.Fatal("no-key behavior changed")
	}
	if s.claimIdempotency(req(a.URL.Path, strings.Repeat("x", maxIdempotencyKeyLen+1)), changed) != idemRejected {
		t.Fatal("oversize key must reject")
	}
}
