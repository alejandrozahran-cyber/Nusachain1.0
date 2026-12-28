package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/mempool"
)

func TestObserverAmbiguousBodyRefusesBeforeState(t *testing.T) {
	const block = `{"height":7,"hash":"h7","prev_hash":"h6","ts":1,"tx_count":0,"successful":0,"failed":0}`
	const tx = `{"hash":"tx-1","height":7,"from":"sender","to":"recipient","amount":"1","fee":"1","sequence":0,"status":"success","ts":1}`
	for _, tc := range []struct{ name, path, body, good string }{
		{"block_duplicate", "/v1/events/block_produced", strings.Replace(block, `"height":7`, `"height":3,"height":7`, 1), block},
		{"block_escaped_duplicate", "/v1/events/block_produced", strings.Replace(block, `"hash":"h7"`, `"hash":"different","ha\u0073h":"h7"`, 1), block},
		{"block_case_alias", "/v1/events/block_produced", strings.Replace(block, `"hash":"h7"`, `"hash":"other","Hash":"h7"`, 1), block},
		{"block_single_alias", "/v1/events/block_produced", strings.Replace(block, `"height":7`, `"HEIGHT":7`, 1), block},
		{"block_unknown", "/v1/events/block_produced", strings.Replace(block, `"height":7`, `"height":7,"extra":1`, 1), block},
		{"block_invalid_utf8", "/v1/events/block_produced", strings.Replace(block, "h7", "h\xff7", 1), block},
		{"block_unpaired_surrogate", "/v1/events/block_produced", strings.Replace(block, "h7", `h\ud8007`, 1), block},
		{"tx_duplicate", "/v1/events/tx_applied", strings.Replace(tx, `"amount":"1"`, `"amount":"9","amount":"1"`, 1), tx},
		{"tx_case_alias", "/v1/events/tx_applied", strings.Replace(tx, `"status":"success"`, `"status":"failed","STATUS":"success"`, 1), tx},
		{"tx_unknown", "/v1/events/tx_applied", strings.Replace(tx, `"hash":"tx-1"`, `"hash":"tx-1","unknown":false`, 1), tx},
		{"tx_invalid_utf8", "/v1/events/tx_applied", strings.Replace(tx, "sender", "send\xffer", 1), tx},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &EventStore{idemMap: make(map[string]time.Time)}
			handler := s.handleBlock
			if tc.path == "/v1/events/tx_applied" {
				handler = s.handleTx
			}
			post := func(body string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
				req.Header.Set("X-Zarax-Event-Token", "synthetic-test")
				req.Header.Set("Idempotency-Key", "fixture")
				rec := httptest.NewRecorder()
				requireEventAuth("synthetic-test", handler)(rec, req)
				return rec
			}
			rec := post(tc.body)
			if rec.Code != http.StatusBadRequest || s.LastBlock != nil || s.LastTx != nil || s.TxTotal != 0 || len(s.headers) != 0 || len(s.idemMap) != 0 {
				t.Fatalf("ambiguous input accepted or modified state: code=%d headers=%d total=%d idem=%d", rec.Code, len(s.headers), s.TxTotal, len(s.idemMap))
			}
			rec = post(tc.good)
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "deduped") {
				t.Fatalf("corrected retry not accepted: %d", rec.Code)
			}
			rec = post(tc.good)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "deduped") {
				t.Fatalf("valid duplicate not deduped: %d", rec.Code)
			}
		})
	}
}

func TestMempoolObserverAmbiguousJSON(t *testing.T) {
	for _, body := range []string{`{"tx_hash":"a","tx_hash":"b"}`, `{"tx_hash":"a","TX_HASH":"b"}`, `{"tx_hash":"a","unknown":true}`, `null`, `[]`, `{"tx_hash":"a","data":"\ud800"}`} {
		s := &EventStore{mempool: mempool.NewMempool()}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/mempool/submit", strings.NewReader(body))
		s.handleMempoolSubmit(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("ambiguous body %q code=%d", body, rec.Code)
		}
	}
}

// Escaped spelling of a single canonical member is valid JSON and must
// remain compatible, along with reordered fields and normal Unicode.
func TestObserverJSONCanonicalCompatibility(t *testing.T) {
	s := &EventStore{}
	req := httptest.NewRequest(http.MethodPost, "/v1/events/block_produced",
		strings.NewReader(" \n"+`{"failed":0,"successful":1,"tx_count":1,"ts":123,"prev_hash":"0xprevious","ha\u0073h":"0xcurrent","height":7}`+"\t"))
	rec := httptest.NewRecorder()
	s.handleBlock(rec, req)
	if rec.Code != http.StatusOK || s.LastBlock == nil || s.LastBlock.Hash != "0xcurrent" || s.LastBlock.Successful != 1 {
		t.Fatalf("valid producer fields not preserved: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/events/tx_applied",
		strings.NewReader(`{"hash":"0xtx","height":7,"from":"sender","to":"recipient","amount":"340282366920938463463374607431768211455","fee":"1","sequence":0,"status":"success","ts":123}`))
	rec = httptest.NewRecorder()
	s.handleTx(rec, req)
	if rec.Code != http.StatusOK || s.TxTotal != 1 || s.LastTx.Amount != "340282366920938463463374607431768211455" {
		t.Fatalf("valid u128 producer amount not preserved: %d", rec.Code)
	}
}
