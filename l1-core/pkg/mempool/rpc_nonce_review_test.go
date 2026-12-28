package mempool

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNonceRPCReviewRefusesInvalidObservations(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{200, `{"jsonrpc":"2.0","id":2,"result":"7"}`},
		{200, `{"result":"7"}`},
		{200, `{"jsonrpc":"2.0","id":1,"result":"7","error":{"code":-1,"message":"fixture"}}`},
		{500, `{"jsonrpc":"2.0","id":1,"result":"7"}`},
		{200, `{"jsonrpc":"2.0","id":1,"result":"7"} {}`},
		{200, `{"jsonrpc":"2.0","id":1,"result":"7"}` + strings.Repeat(" ", 64<<10)},
	} {
		n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		_, ok := NewRustRPCNonceProvider(n.URL)("fixture")
		n.Close()
		if ok {
			t.Errorf("invalid nonce RPC observation accepted: status=%d len=%d", tc.status, len(tc.body))
		}
	}
}

func TestNonceRPCReviewRejectRedirect(t *testing.T) {
	var reached atomic.Bool
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"7"}`))
	}))
	defer sink.Close()
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL, 307)
	}))
	defer n.Close()
	_, ok := NewRustRPCNonceProvider(n.URL)("fixture")
	if ok || reached.Load() {
		t.Error("redirected nonce lookup accepted or contacted other origin")
	}
}

func TestNonceRPCReviewAuthenticatesAndAcceptsZero(t *testing.T) {
	t.Setenv("RPC_API_KEY", "fixture-only-nonce-key")
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "fixture-only-nonce-key" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("configured RPC did not receive scoped credential or identity request")
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0"}`))
	}))
	defer n.Close()
	if nonce, ok := NewRustRPCNonceProvider(n.URL)("fixture"); !ok || nonce != 0 {
		t.Fatal("valid zero nonce refused")
	}
}
