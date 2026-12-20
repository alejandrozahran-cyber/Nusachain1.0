package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestModuleRegistryWiresAllRevivedPackages(t *testing.T) {
	store := &EventStore{}
	m := newModuleRegistry(store)
	store.modules = m
	m.onBlock(BlockProducedEvent{Height: 1, Hash: "abc", PrevHash: "", TxCount: 2})
	m.onTx(TxAppliedEvent{Hash: "tx1", Height: 1, From: "a", To: "b", Amount: "1", Fee: "0.1"})
	stats := m.stats()
	mods, ok := stats["modules"].(map[string]any)
	if !ok {
		t.Fatal("modules stats missing")
	}
	want := []string{"adoption", "blockchain", "compliance", "consensus", "dao", "gas",
		"ipx", "lightclient", "mev", "modular", "oracle", "state", "storage",
		"tokenomics", "ubi", "validators"}
	if len(mods) != len(want) {
		t.Fatalf("expected %d modules, got %d", len(want), len(mods))
	}
	for _, name := range want {
		if _, ok := mods[name]; !ok {
			t.Errorf("module %s not wired", name)
		}
	}
	if stats["authoritative"] != "rust-core" {
		t.Error("authority boundary not stated")
	}
	// Endpoint serves one module and 404s unknown ones.
	rec := httptest.NewRecorder()
	m.handleModules(rec, httptest.NewRequest(http.MethodGet, "/v1/modules/gas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("gas module endpoint: %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["module"] != "gas" {
		t.Fatalf("bad module body: %v %v", body, err)
	}
	rec = httptest.NewRecorder()
	m.handleModules(rec, httptest.NewRequest(http.MethodGet, "/v1/modules/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown module should 404, got %d", rec.Code)
	}
}
