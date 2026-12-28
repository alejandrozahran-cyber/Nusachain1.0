package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestModuleRegistryListsAllResearchCategories(t *testing.T) {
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
			t.Errorf("module %s not listed", name)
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

func TestRegistryNeverPublishesLegacyTokenomicsOrPerformanceFiguresAsLive(t *testing.T) {
	// Counters come from events; the module registry cannot certify state or
	// republish model assumptions such as a 10B supply cap or fixed $2.50 price.
	m := newModuleRegistry(&EventStore{})
	m.onBlock(BlockProducedEvent{Height: 12, Hash: "observed-only", TxCount: 100})
	m.onTx(TxAppliedEvent{Hash: "tx", Height: 12})
	all := m.stats()
	if all["canonical_metrics_available"] != false || all["blocks_seen"] != uint64(1) ||
		all["txs_seen"] != uint64(1) || all["last_observed_height"] != uint64(12) {
		t.Fatal("incorrect event observation boundary")
	}
	mods := all["modules"].(map[string]any)
	for name, raw := range mods {
		descriptor, ok := raw.(map[string]any)
		if !ok || descriptor["canonical_metrics_available"] != false || descriptor["production_service"] != false {
			t.Fatalf("unlabelled module %s", name)
		}
		for _, key := range []string{"supply", "price", "market_cap", "staking", "capacity_tps_bound", "active_pct", "pool_model_units", "daily_distribution_units", "valid"} {
			if _, exists := descriptor[key]; exists {
				t.Fatalf("legacy live-looking metric %s in %s", key, name)
			}
		}
	}
	for _, path := range []string{"/v1/modules", "/v1/modules/tokenomics", "/v1/modules/ubi", "/v1/modules/consensus"} {
		rec := httptest.NewRecorder()
		m.handleModules(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s not available", path)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["canonical_metrics_available"] != false {
			t.Fatalf("missing canonical availability boundary %s", path)
		}
	}
	rec := httptest.NewRecorder()
	m.handleModules(rec, httptest.NewRequest(http.MethodPost, "/v1/modules/tokenomics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatal("capability registry is GET-only")
	}
}

func TestObservedHeaderFetcherRefusesGapsAndMaxHeightWrap(t *testing.T) {
	max := ^uint64(0)
	store := &EventStore{headers: map[uint64]BlockProducedEvent{
		2:   {Height: 2, Hash: "observed-two"},
		max: {Height: max, Hash: "observed-max"},
	}}
	m := newModuleRegistry(store)
	if _, err := m.light.HeaderFetcher(0, 2); err == nil {
		t.Fatal("missing header must not be fabricated")
	}
	headers, err := m.light.HeaderFetcher(max-1, max)
	if err != nil || len(headers) != 1 {
		t.Fatalf("exact observed terminal height not returned: %v", err)
	}
	var event struct {
		Height uint64 `json:"height"`
		Hash   string `json:"hash"`
	}
	if err := json.Unmarshal(headers[0], &event); err != nil || event.Height != max || event.Hash != "observed-max" {
		t.Fatal("header is not exact observed event")
	}
	if _, err := m.light.HeaderFetcher(0, uint64(maxStoredHeaders)+1); err == nil {
		t.Fatal("unbounded retained header range")
	}
}
