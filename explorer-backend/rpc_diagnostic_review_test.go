package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Only synthetic, public fixture markers; no real account or credentials.
// A closed loopback server exercises transport failure without network access.
func TestRPCDiagnosticRedactsConfiguredCredentials(t *testing.T) {
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	node.Close()
	u, err := url.Parse(node.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("fixture-user-marker", "fixture-password-marker")
	u.Path = "/fixture-path-marker"
	c := newRPCClient(u.String(), "fixture-header-marker")
	s := &server{rpc: c}
	assertSafe := func(label, raw string) {
		t.Helper()
		for _, marker := range []string{"fixture-user-marker", "fixture-password-marker", "fixture-path-marker", "fixture-header-marker"} {
			if strings.Contains(raw, marker) {
				t.Errorf("%s contains configured fixture marker %q", label, marker)
			}
		}
		if !strings.Contains(raw, node.URL) {
			t.Errorf("%s omits safe origin", label)
		}
	}
	for _, path := range []string{"/health", "/api/status", "/api/supply"} {
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assertSafe(path, rec.Body.String())
	}
	_, err = c.explorerBlock(context.Background(), 1)
	if err == nil {
		t.Fatal("expected transport failure")
	}
	assertSafe("poller", err.Error())
	store, err := openIndexStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s.index = store
	for _, path := range []string{"/health", "/api/status", "/api/stats"} {
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assertSafe("indexed "+path, rec.Body.String())
	}
}

func TestDiagnosticOriginAndPrivateOutboundTarget(t *testing.T) {
	requests := make(chan string, 2)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "fixture-user" || pass != "fixture-password" || r.Header.Get("x-api-key") != "fixture-key" {
			t.Error("configured authorization not preserved")
		}
		requests <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"height":1,"hash":"fixture-hash"}}`))
		} else {
			_, _ = w.Write([]byte(`{"total_supply":"1"}`))
		}
	}))
	defer node.Close()
	u, err := url.Parse(node.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("fixture-user", "fixture-password")
	u.Path = "/fixture-prefix"
	c := newRPCClient(u.String(), "fixture-key")
	if c.diagnosticOrigin() != node.URL {
		t.Fatal("unexpected public origin")
	}
	s := &server{rpc: c}
	for _, path := range []string{"/api/status", "/api/supply"} {
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status %d", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "fixture-prefix") || strings.Contains(rec.Body.String(), "fixture-password") {
			t.Fatal("config was exposed")
		}
	}
	if got := <-requests; got != "/fixture-prefix/" {
		t.Errorf("RPC target changed: %q", got)
	}
	if got := <-requests; got != "/fixture-prefix/supply" {
		t.Errorf("proxy target changed: %q", got)
	}
	for _, tc := range []struct{ input, expected string }{
		{"https://user:pass@example.test/private?secret=value#frag", "https://example.test"},
		{"http://[::1]:8545/prefix", "http://[::1]:8545"},
		{"not a URL fixture-marker", "configured node"},
		{"ftp://user:pass@example.test/prefix", "configured node"},
	} {
		if got := newRPCClient(tc.input, "").diagnosticOrigin(); got != tc.expected {
			t.Errorf("safe origin = %q; want %q", got, tc.expected)
		}
	}
}
