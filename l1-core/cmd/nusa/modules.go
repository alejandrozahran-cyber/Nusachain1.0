package main

// Module registry wiring the revived Go packages into the sidecar.
//
// Authority boundary: the Rust core is the authoritative chain. These Go
// modules are sidecar models/services fed by the same block/tx events the
// Rust core emits (GO_EVENT_URL). They mirror, measure, and serve stats;
// they never mint, finalize, or override Rust state. UBI/tokenomics here
// are accounting models only — the Rust UBI pool is authoritative and no
// Go claim path pays out.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/adoption"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/blockchain"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/compliance"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/consensus"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/dao"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/gas"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/ipx"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/lightclient"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/mev"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/modular"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/oracle"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/state"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/storage"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/tokenomics"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/ubi"
	"github.com/alejandrozahran-cyber/zahran-2-chain/l1-core/pkg/validators"
)

type moduleRegistry struct {
	mu         sync.Mutex
	adoption   *adoption.AdoptionLayer
	chain      *blockchain.Blockchain
	compliance *compliance.ComplianceLayer
	consensus  *consensus.TurboBFT
	dao        *dao.DAO
	gas        *gas.FeeMarket
	ipx        *ipx.IPXEngine
	light      *lightclient.LightClientPool
	mev        *mev.MEVProtection
	modular    *modular.ModularChain
	oracle     *oracle.OracleNetwork
	pruner     *state.StatePruner
	storage    *storage.DistributedStorage
	tokenomics *tokenomics.TokenomicsEngine
	ubi        *ubi.UBISystem
	ubiDist    *ubi.DistributionEngine
	ubiInteg   *tokenomics.UBIIntegration
	validators *validators.ValidatorNetwork
	blocksSeen uint64
	txsSeen    uint64
}

func newModuleRegistry(store *EventStore) *moduleRegistry {
	ubiSys := ubi.NewUBISystem()
	tok := tokenomics.NewTokenomicsEngine()
	dist := ubi.NewDistributionEngine(ubiSys)
	m := &moduleRegistry{
		adoption:   adoption.NewAdoptionLayer(),
		chain:      blockchain.NewBlockchain(),
		compliance: compliance.NewComplianceLayer(),
		consensus:  consensus.NewTurboBFT(),
		dao:        dao.NewDAO(),
		gas:        gas.NewFeeMarket(),
		ipx:        ipx.NewIPXEngine(),
		light:      lightclient.NewLightClientPool(),
		mev:        mev.NewMEVProtection(),
		modular:    modular.NewModularChain(),
		oracle:     oracle.NewOracleNetwork(),
		pruner:     state.NewStatePruner(state.FullNode),
		storage:    storage.NewDistributedStorage(),
		tokenomics: tok,
		ubi:        ubiSys,
		ubiDist:    dist,
		ubiInteg:   tokenomics.NewUBIIntegration(tok, ubiSys, dist),
		validators: validators.NewValidatorNetwork(),
	}
	// Light client sync fetches real headers from this sidecar's
	// per-height event store. Batch 50 fail-closed: the old fetcher
	// fabricated every header in (from, to] with the LATEST block's
	// hash. Now any height not actually observed is an error.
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
		for h := from + 1; h <= to; h++ {
			ev, ok := store.headers[h]
			if !ok {
				return nil, fmt.Errorf("header %d not observed yet; refusing to fabricate", h)
			}
			b, err := json.Marshal(map[string]any{
				"height": ev.Height, "hash": ev.Hash, "prev_hash": ev.PrevHash,
				"ts": ev.Timestamp, "tx_count": ev.TxCount,
			})
			if err != nil {
				return nil, err
			}
			headers = append(headers, b)
		}
		return headers, nil
	}
	return m
}

// onBlock mirrors a Rust block event into the Go modules.
func (m *moduleRegistry) onBlock(e BlockProducedEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blocksSeen++
	blk := blockchain.NewBlock(e.Height, nil, e.PrevHash, "", 0)
	blk.Hash = e.Hash
	_ = m.chain.AddBlock(blk)
	m.gas.AdjustBaseFee(uint64(e.TxCount) * 21000)
	m.pruner.SetState("last_block_hash", []byte(e.Hash), e.Height)
	m.light.CreateCheckpoint(e.Height, e.Hash, "", nil, uint64(e.TxCount), 0)
	m.light.LatestBlock = e.Height
	m.tokenomics.AdjustInflation(e.Height)
	m.tokenomics.UpdateVelocity(m.txsSeen, 0)
}

// onTx mirrors a Rust tx event into the Go modules.
func (m *moduleRegistry) onTx(e TxAppliedEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.txsSeen++
	amount, _ := strconv.ParseFloat(e.Amount, 64)
	fee, _ := strconv.ParseFloat(e.Fee, 64)
	tx := blockchain.NewTransaction(e.From, e.To, amount, fee, nil)
	tx.ID = e.Hash
	_ = tx
	m.mev.DetectFrontrun(mev.Transaction{From: e.From, To: e.To})
}

func (m *moduleRegistry) stats() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	metrics := m.consensus.GetMetrics()
	return map[string]any{
		"authoritative": "rust-core",
		"blocks_seen":   m.blocksSeen,
		"txs_seen":      m.txsSeen,
		"modules": map[string]any{
			"adoption":   m.adoption.GetStats(),
			"blockchain": map[string]any{"height": m.chain.GetHeight(), "valid": m.chain.IsValid()},
			"compliance": m.compliance.GetStats(),
			"consensus": map[string]any{
				"validators": len(m.consensus.Validators), "capacity_tps_bound": metrics.TPS,
				"block_time_s": metrics.BlockTime, "active_pct": metrics.ValidatorUptime,
				"note": "vote-counting model; Rust BFT is authoritative",
			},
			"dao":         m.dao.GetStats(),
			"gas":         m.gas.GetStats(),
			"ipx":         m.ipx.GetStats(),
			"lightclient": m.light.GetPoolStats(),
			"mev":         m.mev.GetStats(),
			"modular":     m.modular.GetStats(),
			"oracle":      m.oracle.GetNetworkStats(),
			"state":       m.pruner.GetStats(),
			"storage":     m.storage.GetStats(),
			"tokenomics":  m.tokenomics.GetStats(),
			"ubi": map[string]any{
				"pool_model_units": m.ubi.UBIPool, "daily_distribution_units": m.ubi.DailyDistribution,
				"note": "accounting model only; Rust UBI pool is authoritative, Go pays nothing",
			},
			"validators": m.validators.GetStats(),
		},
	}
}

func (m *moduleRegistry) handleModules(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, map[string]any{"module": name, "authoritative": "rust-core", "stats": one})
}
