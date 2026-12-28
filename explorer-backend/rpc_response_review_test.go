package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Synthetic loopback observations only; never authoritative ledger state.
func TestRPCResponseReviewRefusesMismatchedIdentity(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":2,"result":"42"}`,
		`{"jsonrpc":"1.0","id":1,"result":"42"}`,
		`{"result":"42"}`,
		`{"jsonrpc":"2.0","id":"1","result":"42"}`,
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := newRPCClient(n.URL, "").call("nusa_getBalance", []any{})
		n.Close()
		if err == nil {
			t.Errorf("uncorrelated response accepted: %s", body)
		}
	}
}

func TestRPCResponseReviewRefusesWrongBlockAndTx(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"height":8,"hash":"h8"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"hash":"no-height"}}`,
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		c := newRPCClient(n.URL, "")
		_, err := c.block(context.Background(), 7)
		n.Close()
		if err == nil || len(c.blockCache) != 0 {
			t.Errorf("wrong block cached or accepted: %s", body)
		}
	}
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"hash":"other","height":7}}`))
	}))
	defer n.Close()
	if _, err := newRPCClient(n.URL, "").tx(context.Background(), "wanted"); err == nil {
		t.Error("unrelated transaction accepted")
	}
}

func TestRPCResponseReviewRejectsEncodingAndRetainsNull(t *testing.T) {
	for _, encoding := range []string{"", "gzip"} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept-Encoding") != "identity" {
				t.Error("identity not requested")
			}
			if encoding != "" {
				w.Header().Set("Content-Encoding", encoding)
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":null}`))
		}))
		got, err := newRPCClient(n.URL, "").call("nusa_getBlock", []any{7})
		n.Close()
		if encoding == "" && (err != nil || got != nil) {
			t.Errorf("null result changed: %v %v", got, err)
		}
		if encoding != "" && err == nil {
			t.Error("encoded result accepted")
		}
	}
}
