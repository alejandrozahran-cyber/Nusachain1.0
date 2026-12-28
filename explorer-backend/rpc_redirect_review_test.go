package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRPCDoesNotFollowRedirects(t *testing.T) {
	for _, code := range []int{302, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			const fixtureKey = "disposable-test-only-rpc-key"
			var redirected atomic.Int32
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redirected.Add(1)
				if r.Header.Get("x-api-key") == fixtureKey {
					t.Error("synthetic credential crossed configured RPC origin")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"result":123,"height":1,"txs":[]}`))
			}))
			defer sink.Close()
			var initial atomic.Int32
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				initial.Add(1)
				if r.Header.Get("x-api-key") != fixtureKey {
					t.Error("configured RPC did not receive credential")
				}
				http.Redirect(w, r, sink.URL, code)
			}))
			defer node.Close()
			c := newRPCClient(node.URL, fixtureKey)
			if _, err := c.callCtx(context.Background(), "nusa_getMempoolSize", []any{}); err == nil {
				t.Error("redirected JSON-RPC accepted")
			}
			if _, err := c.explorerBlock(context.Background(), 1); err == nil {
				t.Error("redirected explorer block accepted")
			}
			rec := httptest.NewRecorder()
			(&server{rpc: c}).proxyExplorer(rec, httptest.NewRequest(http.MethodGet, "/local", nil), "/explorer/block/1")
			if rec.Code != http.StatusBadGateway {
				t.Errorf("redirected proxy status = %d, want 502", rec.Code)
			}
			if initial.Load() != 3 || redirected.Load() != 0 {
				t.Errorf("initial=%d, redirected=%d; want 3 and 0", initial.Load(), redirected.Load())
			}
		})
	}
}
