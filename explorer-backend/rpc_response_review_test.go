package main

import (
	"bytes"
	"compress/gzip"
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

func TestRPCResponseRejectsAmbiguousJSON(t *testing.T) {
	for i, body := range []string{
		`{"jsonrpc":"2.0","id":2,"id":1,"result":"42"}`,
		`{"jsonrpc":"2.0","id":1,"result":"7","result":"42"}`,
		`{"jsonrpc":"2.0","id":1,"result":{"x":1,"\u0078":2}}`,
		`{"jsonrpc":"2.0","id":2,"ID":1,"result":"42"}`,
		`{"jsonrpc":"2.0","ID":1,"result":"42"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"\xff\"}",
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := newRPCClient(n.URL, "").call("nusa_getBalance", []any{})
		n.Close()
		if err == nil {
			t.Errorf("ambiguous RPC response %d accepted", i)
		}
	}
}

func TestRPCBlockCaseAliasCannotOverrideCanonicalHeight(t *testing.T) {
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"height":8,"HEIGHT":7,"hash":"h8"}}`))
	}))
	defer n.Close()
	c := newRPCClient(n.URL, "")
	if _, err := c.block(context.Background(), 7); err == nil || len(c.blockCache) != 0 {
		t.Error("case alias overrode canonical height and allowed wrong observation")
	}
}

func TestProxyExplorerRejectsAmbiguousAndEncodedJSON(t *testing.T) {
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write([]byte(`{"history":[]}`))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		encoding string
		body     []byte
	}{
		{"", []byte(`{"history":[1],"history":[]}`)},
		{"", []byte("{\"history\":[\"\xff\"]}")},
		{"gzip", compressed.Bytes()},
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.encoding != "" {
				w.Header().Set("Content-Encoding", tc.encoding)
			}
			_, _ = w.Write(tc.body)
		}))
		rec := httptest.NewRecorder()
		(&server{rpc: newRPCClient(n.URL, "")}).proxyExplorer(rec, httptest.NewRequest(http.MethodGet, "/local", nil), "/explorer/block/1", "history")
		n.Close()
		if rec.Code != http.StatusBadGateway {
			t.Errorf("ambiguous/encoded proxy response %d status=%d", i, rec.Code)
		}
	}
}

func TestFreshRPCBlocksRejectInvalidBeforeCaching(t *testing.T) {
	for i, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"height":8,"hash":"h8"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"hash":"no-height"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"height":7}}`,
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		c := newRPCClient(n.URL, "")
		_, err := c.blockFresh(context.Background(), 7)
		if err == nil || len(c.blockCache) != 0 {
			t.Errorf("fresh block %d accepted/cached", i)
		}
		if i > 0 {
			c = newRPCClient(n.URL, "")
			_, err = c.latestBlockFresh(context.Background())
			if err == nil || c.tip != nil || len(c.blockCache) != 0 {
				t.Errorf("invalid latest block %d cached", i)
			}
		}
		n.Close()
	}
}

func TestExplorerDetailRejectsAmbiguousObservation(t *testing.T) {
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write([]byte(`{"height":7,"hash":"h7","txs":[]}`))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		encoding string
		body     []byte
	}{
		{"", []byte(`{"height":7,"hash":"h7","txs":[{}],"txs":[]}`)},
		{"", []byte(`{"height":8,"HEIGHT":7,"hash":"h7","txs":[]}`)},
		{"", []byte(`{"hash":"h7","txs":[]}`)},
		{"gzip", compressed.Bytes()},
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.encoding != "" {
				w.Header().Set("Content-Encoding", tc.encoding)
			}
			_, _ = w.Write(tc.body)
		}))
		_, err := newRPCClient(n.URL, "").explorerBlock(context.Background(), 7)
		n.Close()
		if err == nil {
			t.Errorf("ambiguous explorer detail %d accepted", i)
		}
	}
}
