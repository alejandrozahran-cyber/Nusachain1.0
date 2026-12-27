package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	for _, values := range []map[string]string{
		{"DATABASE_URL": "postgres://example/db"},
		{"DATABASE_URL": "postgres://example/db", "NUSA_GO_EVENT_TOKEN": "test-token"},
		{"DATABASE_URL": "postgres://example/db", "NUSA_GO_DATABASE_URL": "postgres://example/mirror", "NUSA_GO_EVENT_TOKEN": "test-token"},
	} {
		_, err := loadSidecarConfig(getenvFrom(values))
		if err == nil || !strings.Contains(err.Error(), "generic DATABASE_URL") {
			t.Fatal("generic DATABASE_URL must be refused, not inherited")
		}
	}
	_, err := loadSidecarConfig(getenvFrom(map[string]string{
		"NUSA_GO_DATABASE_URL": "postgres://example/mirror",
	}))
	if err == nil || !strings.Contains(err.Error(), "NUSA_GO_EVENT_TOKEN") {
		t.Fatal("dedicated mirror DSN without event token must fail closed")
	}
	cfg, err := loadSidecarConfig(getenvFrom(map[string]string{
		"NUSA_GO_DATABASE_URL": "postgres://example/mirror",
		"NUSA_GO_EVENT_TOKEN":  "test-token",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.eventToken != "test-token" || !cfg.dbConfigured || cfg.dbURL != "postgres://example/mirror" {
		t.Fatal("dedicated mirror configuration not preserved")
	}
}

func TestSidecarDBDisabledByDefault(t *testing.T) {
	cfg, err := loadSidecarConfig(getenvFrom(map[string]string{}))
	if err != nil || cfg.dbConfigured || cfg.dbURL != "" {
		t.Fatal("default sidecar must not configure a database")
	}
	db, err := initDB(cfg.dbURL)
	if err != nil || db != nil {
		t.Fatal("disabled mirror must not open a database")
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
		{"header ok", map[string]string{"X-Zarax-Event-Token": "s3cret-token"}, http.StatusOK},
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

// Batch 50: PQ endpoint must not claim a Go Dilithium implementation.
func TestPQSchemesHonest(t *testing.T) {
	rec := httptest.NewRecorder()
	handlePQSchemes(rec, httptest.NewRequest(http.MethodGet, "/v1/crypto/schemes", nil))
	var body struct {
		Default        *string  `json:"default"`
		Schemes        []string `json:"schemes"`
		NotImplemented []string `json:"not_implemented"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Default != nil || len(body.Schemes) != 0 {
		t.Fatalf("Go sidecar has no PQ signature scheme: %+v", body)
	}
	found := false
	for _, name := range body.NotImplemented {
		if name == "ML-DSA-44" {
			found = true
		}
	}
	if !found {
		t.Fatal("ML-DSA-44 must be listed not_implemented for the Go sidecar")
	}
}

// Batch 50: invalid first attempt must not burn the idempotency key;
// duplicates dedupe; keys are endpoint-scoped and length-capped.
func TestIdempotencyClaimAfterValidate(t *testing.T) {
	store := &EventStore{idemMap: make(map[string]time.Time)}
	post := func(path, body, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Idempotency-Key", key)
		rec := httptest.NewRecorder()
		store.handleBlock(rec, req)
		return rec
	}
	good := `{"height":7,"hash":"h7","prev_hash":"h6","ts":1,"tx_count":0,"successful":0,"failed":0}`
	if rec := post("/v1/events/block_produced", `{"height":0}`, "k1"); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid event: %d", rec.Code)
	}
	if rec := post("/v1/events/block_produced", good, "k1"); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "deduped") {
		t.Fatalf("corrected retry must process, not dedupe: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post("/v1/events/block_produced", good, "k1"); !strings.Contains(rec.Body.String(), "deduped") {
		t.Fatalf("true duplicate must dedupe: %s", rec.Body.String())
	}
	if store.headers[7].Hash != "h7" {
		t.Fatal("real per-height header must be stored")
	}
	long := strings.Repeat("x", maxIdempotencyKeyLen+1)
	if rec := post("/v1/events/block_produced", good, long); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("oversized key: %d", rec.Code)
	}
}

// Batch 50: oversized / trailing-data bodies are rejected.
func TestDecodeJSONBodyCaps(t *testing.T) {
	store := &EventStore{idemMap: make(map[string]time.Time)}
	big := `{"height":1,"hash":"` + strings.Repeat("a", maxEventBodyBytes) + `","prev_hash":"p"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/events/block_produced", strings.NewReader(big))
	rec := httptest.NewRecorder()
	store.handleBlock(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/events/block_produced",
		strings.NewReader(`{"height":1,"hash":"h","prev_hash":"p"} {"extra":1}`))
	rec = httptest.NewRecorder()
	store.handleBlock(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing data: %d", rec.Code)
	}
}
