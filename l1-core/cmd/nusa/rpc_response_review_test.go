package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// All inputs are private loopback fixtures, not real chain data.
func TestRustRPCResponseReviewRefusesMalformedObservation(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":2,"result":"42"}`,
		`{"result":"42"}`,
		`{"jsonrpc":"2.0","id":1,"result":null}`,
		`{"jsonrpc":"2.0","id":1,"result":42} {}`,
		`{"jsonrpc":"2.0","id":1,"result":42}` + strings.Repeat(" ", 64<<10),
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := fetchRustMempool(n.URL)
		n.Close()
		if err == nil {
			t.Errorf("malformed or oversized mempool observation accepted (bytes=%d)", len(body))
		}
	}
}

func TestRustRPCResponseReviewValidZeroAndEncoding(t *testing.T) {
	for _, tc := range []struct {
		encoding, body string
		wantError      bool
	}{
		{"", `{"jsonrpc":"2.0","id":1,"result":"0"}`, false},
		{"", `{"jsonrpc":"2.0","id":1,"result":0}`, false},
		{"gzip", `{"jsonrpc":"2.0","id":1,"result":0}`, true},
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept-Encoding") != "identity" {
				t.Error("identity not requested")
			}
			if tc.encoding != "" {
				w.Header().Set("Content-Encoding", tc.encoding)
			}
			_, _ = w.Write([]byte(tc.body))
		}))
		got, err := fetchRustMempool(n.URL)
		n.Close()
		if (err != nil) != tc.wantError || (!tc.wantError && got != 0) {
			t.Fatalf("got=%d err=%v", got, err)
		}
	}
}

func TestRustRPCResponseRejectsAmbiguousJSON(t *testing.T) {
	for i, body := range []string{
		`{"jsonrpc":"2.0","id":2,"id":1,"result":"42"}`,
		`{"jsonrpc":"2.0","id":1,"result":7,"result":"42"}`,
		`{"jsonrpc":"2.0","id":1,"result":"42","extra":{"x":1,"\u0078":2}}`,
		`{"jsonrpc":"2.0","id":2,"ID":1,"result":"42"}`,
		`{"jsonrpc":"2.0","ID":1,"result":"42"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"42\",\"extra\":\"\xff\"}",
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := fetchRustMempool(n.URL)
		n.Close()
		if err == nil {
			t.Errorf("ambiguous mempool observation %d accepted", i)
		}
	}
}
