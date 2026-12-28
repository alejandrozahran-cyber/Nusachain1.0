package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRustRPCDoesNotFollowRedirects(t *testing.T) {
	const fixtureKey = "disposable-test-only-observer-key"
	t.Setenv("RPC_API_KEY", fixtureKey)
	for _, code := range []int{302, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var redirected atomic.Int32
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redirected.Add(1)
				if r.Header.Get("x-api-key") == fixtureKey {
					t.Error("synthetic credential crossed configured RPC origin")
				}
				_, _ = w.Write([]byte(`{"result":"123"}`))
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
			if _, err := fetchRustMempool(node.URL); err == nil {
				t.Error("redirected mempool result accepted")
			}
			if initial.Load() != 1 || redirected.Load() != 0 {
				t.Errorf("initial=%d redirected=%d; want 1 and 0", initial.Load(), redirected.Load())
			}
		})
	}
}

func TestRustRPCDirectResultStillAccepted(t *testing.T) {
	const fixtureKey = "disposable-test-only-observer-key"
	t.Setenv("RPC_API_KEY", fixtureKey)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != fixtureKey {
			t.Error("configured RPC missing credential")
		}
		if r.Method != http.MethodPost {
			t.Error("configured RPC missing POST")
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"123"}`))
	}))
	defer node.Close()
	got, err := fetchRustMempool(node.URL)
	if err != nil || got != 123 {
		t.Fatalf("direct RPC result=%d error=%v", got, err)
	}
}
