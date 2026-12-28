package main

// The Go sidecar is an event observer, never a second L1. Historical
// research/model packages stay in pkg/ for isolated development and tests;
// their simulated supply, price, quorum, gas, UBI and validator counts
// must not be served as canonical network metrics. The public registry
// identifies capabilities and event observations, not production features.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/lightclient"
)

type moduleRegistry struct {
	mu         sync.Mutex
	light      *lightclient.LightClientPool
	blocksSeen uint64
	txsSeen    uint64
	lastHeight uint64
	lastHash   string
}

func newModuleRegistry(store *EventStore) *moduleRegistry {
	m := &moduleRegistry{light: lightclient.NewLightClientPool()}
	// Header observations are not finality or validator certificates. Keep
	// the real-event fetcher for local research; never fabricate gaps or
	// promote an observed event to a cryptographically verified checkpoint.
	m.light.HeaderFetcher = func(from, to uint64) ([][]byte, error) {
		if to <= from {
			return nil, fmt.Errorf("invalid header range (%d, %d]", from, to)
		}
		if to-from > maxStoredHeaders {
			return nil, fmt.Errorf("header range %d exceeds retained window %d", to-from, maxStoredHeaders)
		}
		store.mu.RLock()
		defer store.mu.RUnlock()
		headers := make([][]byte, 0, to-from)
		for h := from + 1; ; h++ {
			ev, ok := store.headers[h]
			if !ok || ev.Height != h {
				return nil, fmt.Errorf("header %d not observed at its exact height; refusing to fabricate", h)
			}
			b, err := json.Marshal(map[string]any{
				"height": ev.Height, "hash": ev.Hash, "prev_hash": ev.PrevHash,
				"ts": ev.Timestamp, "tx_count": ev.TxCount,
			})
			if err != nil {
				return nil, err
			}
			headers = append(headers, b)
			if h == to {
				break // avoid wraparound at MaxUint64
			}
		}
		return headers, nil
	}
	return m
}

func (m *moduleRegistry) onBlock(e BlockProducedEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Raw observed event only: not validated canonical state, not a unique
	// block count, and not proof of finality. No simulation is advanced.
	m.blocksSeen++
	m.lastHeight = e.Height
	m.lastHash = e.Hash
}

func (m *moduleRegistry) onTx(_ TxAppliedEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.txsSeen++
}

func modelDescriptor(note string) map[string]any {
	return map[string]any{
		"status":                      "research_model",
		"canonical_metrics_available": false,
		"production_service":          false,
		"note":                        note,
	}
}

func (m *moduleRegistry) stats() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]any{
		"authoritative":               "rust-core",
		"data_source":                 "go-sidecar-event-observations",
		"canonical_metrics_available": false,
		"blocks_seen":                 m.blocksSeen,
		"txs_seen":                    m.txsSeen,
		"last_observed_height":        m.lastHeight,
		"last_observed_hash":          m.lastHash,
		"note":                        "Event counts are not validated chain totals or performance measurements. Fetch canonical state from Rust L1.",
		"modules": map[string]any{
			"adoption": modelDescriptor("Research integrations; no production merchant, IoT or payment-rail activity measured here."),
			"blockchain": map[string]any{
				"status": "event_observer", "canonical_metrics_available": false,
				"production_service": false, "note": "Observed Rust events, not a separately validated blockchain.",
			},
			"compliance": modelDescriptor("Identity/compliance experiments; no certified ZK identity or compliance claim."),
			"consensus":  modelDescriptor("Legacy vote-counting model; Rust BFT is authoritative. No measured TPS, finality or uptime here."),
			"dao":        modelDescriptor("Legacy governance model; use Rust governance for canonical proposals and treasury."),
			"gas":        modelDescriptor("Fee-market simulation, not a live gas quote; use Rust RPC."),
			"ipx":        modelDescriptor("Research cross-chain execution model; not a deployed trustless bridge."),
			"lightclient": map[string]any{
				"status": "event_observer", "canonical_metrics_available": false,
				"production_service": false, "note": "Header observations only; not certified light-client finality or validator proofs.",
			},
			"mev":     modelDescriptor("Research MEV model; no claim of live ordering, protection or guarantees."),
			"modular": modelDescriptor("Research execution, settlement and data-availability models; actual L2 is Rust/WASM."),
			"oracle":  modelDescriptor("Research oracle model; no live asset-price observation here."),
			"state":   modelDescriptor("Research state pruning; Rust storage is authoritative."),
			"storage": modelDescriptor("Research distributed-storage model; no live storage guarantees."),
			"tokenomics": map[string]any{
				"status": "research_model", "canonical_metrics_available": false,
				"production_service": false, "canonical_supply": nil, "market_price_usd": nil,
				"note": "Legacy numerical assumptions are deliberately not exposed as chain supply, staking, inflation or price. Use Rust supply data and independent market sources.",
			},
			"ubi": map[string]any{
				"status": "research_model", "canonical_metrics_available": false,
				"production_service": false, "canonical_pool": nil,
				"note": "Rust UBI is authoritative. No modeled pool, entitlement, distribution or payment is reported as live.",
			},
			"validators": modelDescriptor("Research validator/network models; no canonical membership, stake or uptime from this service."),
		},
	}
}

func (m *moduleRegistry) handleModules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/modules"), "/")
	all := m.stats()
	if name == "" {
		writeJSON(w, all)
		return
	}
	mods, _ := all["modules"].(map[string]any)
	one, ok := mods[name]
	if !ok {
		http.Error(w, "unknown module", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{
		"module": name, "authoritative": "rust-core",
		"data_source":                 "go-sidecar-capability-registry",
		"canonical_metrics_available": false,
		"stats":                       one,
	})
}
