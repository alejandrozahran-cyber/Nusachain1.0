package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func getenvFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestSidecarConfigDefaultsLocalhostNoCORS(t *testing.T) {
	cfg, err := loadSidecarConfig(getenvFrom(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.bindAddr != "127.0.0.1" {
		t.Fatalf("default bind must be localhost, got %q", cfg.bindAddr)
	}
	if len(cfg.corsOrigins) != 0 {
		t.Fatalf("default CORS allowlist must be empty, got %v", cfg.corsOrigins)
	}
}

func TestSidecarConfigDBRequiresTokenFailClosed(t *testing.T) {
	_, err := loadSidecarConfig(getenvFrom(map[string]string{
		"DATABASE_URL": "postgres://example/db",
	}))
	if err == nil {
		t.Fatal("DATABASE_URL without event token must fail closed")
	}
	cfg, err := loadSidecarConfig(getenvFrom(map[string]string{
		"DATABASE_URL":        "postgres://example/db",
		"NUSA_GO_EVENT_TOKEN": "s3cret-token",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.eventToken != "s3cret-token" || !cfg.dbConfigured {
		t.Fatalf("unexpected cfg %+v", cfg)
	}
}

func TestSidecarConfigRejectsWildcardCORS(t *testing.T) {
	if _, err := loadSidecarConfig(getenvFrom(map[string]string{
		"NUSA_GO_CORS_ORIGINS": "*",
	})); err == nil {
		t.Fatal("wildcard CORS must be rejected")
	}
	cfg, err := loadSidecarConfig(getenvFrom(map[string]string{
		"NUSA_GO_CORS_ORIGINS": "https://explorer.example, http://127.0.0.1:3000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.corsOrigins) != 2 {
		t.Fatalf("expected 2 allowlisted origins, got %v", cfg.corsOrigins)
	}
}

func TestRequireEventAuth(t *testing.T) {
	handler := requireEventAuth("s3cret-token", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	cases := []struct {
		name   string
		header map[string]string
		want   int
	}{
		{"no token", nil, http.StatusUnauthorized},
		{"wrong token", map[string]string{"Authorization": "Bearer nope"}, http.StatusUnauthorized},
		{"bearer ok", map[string]string{"Authorization": "Bearer s3cret-token"}, http.StatusOK},
		{"header ok", map[string]string{"X-Nusa-Event-Token": "s3cret-token"}, http.StatusOK},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", nil)
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: got %d want %d", tc.name, rec.Code, tc.want)
		}
	}
}

func TestCORSAllowlistOnly(t *testing.T) {
	handler := withCORS([]string{"https://explorer.example"}, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	for origin, want := range map[string]string{
		"https://explorer.example": "https://explorer.example",
		"https://evil.example":     "",
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != want {
			t.Fatalf("origin %s: ACAO %q want %q", origin, got, want)
		}
	}
}
