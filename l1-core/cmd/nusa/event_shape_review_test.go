package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestObserverBlockEventMatchesIncludedTransactionSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		status        int
	}{
		{"all_failed_attempts", `{"height":1,"hash":"h","prev_hash":"p","tx_count":0,"successful":0,"failed":2}`, 200},
		{"mixed", `{"height":2,"hash":"h2","prev_hash":"h","tx_count":1,"successful":1,"failed":2}`, 200},
		{"negative_success", `{"height":1,"hash":"h","prev_hash":"p","tx_count":0,"successful":-1,"failed":0}`, 400},
		{"negative_failed", `{"height":1,"hash":"h","prev_hash":"p","tx_count":1,"successful":1,"failed":-1}`, 400},
		{"mismatch_included", `{"height":1,"hash":"h","prev_hash":"p","tx_count":2,"successful":1,"failed":1}`, 400},
		{"height_not_mirrorable", `{"height":9223372036854775808,"hash":"h","prev_hash":"p","tx_count":0}`, 400},
		{"tx_count_not_mirrorable", `{"height":1,"hash":"h","prev_hash":"p","tx_count":2147483648,"successful":2147483648}`, 400},
		{"nul_hash", `{"height":1,"hash":"h\u0000","prev_hash":"p","tx_count":0}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &EventStore{}
			req := httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(tc.payload))
			req.Header.Set("Idempotency-Key", "fixture")
			rec := httptest.NewRecorder()
			s.handleBlock(rec, req)
			if rec.Code != tc.status {
				t.Errorf("status=%d want=%d", rec.Code, tc.status)
			}
			if tc.status == 400 && (s.LastBlock != nil || len(s.headers) != 0 || len(s.idemMap) != 0) {
				t.Error("invalid observation mutated state")
			}
		})
	}
}

func TestObserverTxEventRequiresExactMirrorableRawUnits(t *testing.T) {
	for _, tc := range []struct {
		name              string
		height, seq       uint64
		amount, fee, hash string
		status            int
	}{
		{"max_amount", 1, 0, "340282366920938463463374607431768211455", "0", "h", 200},
		{"overflow_amount", 1, 0, "340282366920938463463374607431768211456", "0", "h", 400},
		{"fractional", 1, 0, "1.5", "0", "h", 400},
		{"leading_zero", 1, 0, "01", "0", "h", 400},
		{"negative", 1, 0, "-1", "0", "h", 400},
		{"nan", 1, 0, "NaN", "0", "h", 400},
		{"exponent", 1, 0, "1e2", "0", "h", 400},
		{"overflow_fee", 1, 0, "1", "340282366920938463463374607431768211456", "h", 400},
		{"zero_height", 0, 0, "1", "0", "h", 400},
		{"height_not_mirrorable", 9223372036854775808, 0, "1", "0", "h", 400},
		{"sequence_not_mirrorable", 1, 9223372036854775808, "1", "0", "h", 400},
		{"overlong_hash", 1, 0, "1", "0", strings.Repeat("h", 129), 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &EventStore{}
			payload := fmt.Sprintf(`{"height":%d,"sequence":%d,"hash":%q,"from":"a","to":"b","amount":%q,"fee":%q,"status":"success"}`, tc.height, tc.seq, tc.hash, tc.amount, tc.fee)
			req := httptest.NewRequest(http.MethodPost, "/v1/events/tx_applied", strings.NewReader(payload))
			req.Header.Set("Idempotency-Key", "fixture")
			rec := httptest.NewRecorder()
			s.handleTx(rec, req)
			if rec.Code != tc.status {
				t.Errorf("status=%d want=%d", rec.Code, tc.status)
			}
			if tc.status == 400 && (s.LastTx != nil || s.TxTotal != 0 || len(s.idemMap) != 0) {
				t.Error("invalid observation mutated state")
			}
		})
	}
}
