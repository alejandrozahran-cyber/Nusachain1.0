package modular

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/kzg"
)

// Modular Architecture - Separation of Execution, Settlement, DA.
// Go-side model; the Rust core is authoritative for execution/settlement.

type ModularChain struct {
	ExecutionLayer  *ExecutionLayer
	SettlementLayer *SettlementLayer
	DALayer         *DataAvailabilityLayer
	ConsensusLayer  *ConsensusLayer
}

// === EXECUTION LAYER ===
type ExecutionLayer struct {
	Executors     []*Executor
	TxQueue       chan Transaction
	ExecutedTxs   []Transaction
	ThroughputTPS float64
	mu            sync.Mutex
}

type Executor struct {
	ID          int
	Busy        bool
	Processed   uint64
	AvgExecTime float64
}

type Transaction struct {
	Hash      string
	From      string
	To        string
	Value     uint64
	Data      []byte
	GasUsed   uint64
	Nonce     uint64
	Priority  float64
	Timestamp time.Time
}

// === SETTLEMENT LAYER ===
type SettlementLayer struct {
	Batches          []*Batch
	FinalizationTime time.Duration
	BatchSize        int
}

type Batch struct {
	BatchID      uint64
	Transactions []string // Tx hashes
	StateRoot    string
	Timestamp    time.Time
	Finalized    bool
}

// === DATA AVAILABILITY LAYER ===
type DataAvailabilityLayer struct {
	DataShards       map[uint64]*DataShard
	Validators       []string
	RedundancyFactor int // 3x redundancy
	CompressionRatio float64
}

type DataShard struct {
	ShardID   uint64
	Data      []byte
	Proof     []byte   // KZG commitment
	Replicas  []string // Validator addresses storing this shard
	Timestamp time.Time
}

var kzgSRSCache sync.Map

// === CONSENSUS LAYER ===
type ConsensusLayer struct {
	Validators    []string
	CurrentBlock  uint64
	ConsensusType string // "TurboBFT"
}

func NewModularChain() *ModularChain {
	return &ModularChain{
		ExecutionLayer:  NewExecutionLayer(),
		SettlementLayer: NewSettlementLayer(),
		DALayer:         NewDataAvailabilityLayer(),
		ConsensusLayer:  NewConsensusLayer(),
	}
}

func NewExecutionLayer() *ExecutionLayer {
	el := &ExecutionLayer{
		Executors:   make([]*Executor, 16), // 16 parallel executors
		TxQueue:     make(chan Transaction, 100000),
		ExecutedTxs: make([]Transaction, 0),
	}

	// Initialize executors
	for i := 0; i < 16; i++ {
		el.Executors[i] = &Executor{
			ID:          i,
			Busy:        false,
			Processed:   0,
			AvgExecTime: 0,
		}
	}

	return el
}

func NewSettlementLayer() *SettlementLayer {
	return &SettlementLayer{
		Batches:          make([]*Batch, 0),
		FinalizationTime: 2 * time.Second,
		BatchSize:        10000, // 10K txs per batch
	}
}

func NewDataAvailabilityLayer() *DataAvailabilityLayer {
	return &DataAvailabilityLayer{
		DataShards:       make(map[uint64]*DataShard),
		Validators:       make([]string, 0),
		RedundancyFactor: 3,
		CompressionRatio: 0.3, // 70% compression
	}
}

func NewConsensusLayer() *ConsensusLayer {
	return &ConsensusLayer{
		Validators:    make([]string, 100),
		CurrentBlock:  0,
		ConsensusType: "TurboBFT",
	}
}

// === EXECUTION LAYER METHODS ===

// Execute transactions in parallel
func (el *ExecutionLayer) ExecuteParallel(txs []Transaction) {
	startTime := time.Now()

	var wg sync.WaitGroup

	// Distribute transactions to executors
	for i, tx := range txs {
		executorID := i % len(el.Executors)
		executor := el.Executors[executorID]

		wg.Add(1)
		go func(tx Transaction, exec *Executor) {
			defer wg.Done()

			// Execute transaction
			execStart := time.Now()
			el.executeSingle(tx)
			execTime := time.Since(execStart).Milliseconds()

			// Update executor stats
			exec.Processed++
			exec.AvgExecTime = (exec.AvgExecTime + float64(execTime)) / 2.0

		}(tx, executor)
	}

	wg.Wait()

	duration := time.Since(startTime).Seconds()
	el.ThroughputTPS = float64(len(txs)) / duration

	fmt.Printf("⚡ Executed %d txs in %.3fs (%.0f TPS)\n", len(txs), duration, el.ThroughputTPS)
}

func (el *ExecutionLayer) executeSingle(tx Transaction) {
	// Records the transaction in the execution layer's local log.
	// Authoritative execution happens in the Rust core / L2 WASM VM.

	el.mu.Lock()
	el.ExecutedTxs = append(el.ExecutedTxs, tx)
	el.mu.Unlock()
}

// === SETTLEMENT LAYER METHODS ===

// Create batch of transactions
func (sl *SettlementLayer) CreateBatch(txHashes []string, stateRoot string) *Batch {
	batch := &Batch{
		BatchID:      uint64(len(sl.Batches)) + 1,
		Transactions: txHashes,
		StateRoot:    stateRoot,
		Timestamp:    time.Now(),
		Finalized:    false,
	}

	sl.Batches = append(sl.Batches, batch)

	fmt.Printf("📦 Batch created: #%d (%d txs)\n", batch.BatchID, len(txHashes))

	return batch
}

// Finalize batch (after consensus)
func (sl *SettlementLayer) FinalizeBatch(batchID uint64) bool {
	for _, batch := range sl.Batches {
		if batch.BatchID == batchID && !batch.Finalized {
			batch.Finalized = true

			fmt.Printf("✅ Batch finalized: #%d\n", batchID)
			return true
		}
	}

	return false
}

// === DATA AVAILABILITY LAYER METHODS ===

// Post data to DA layer
func (da *DataAvailabilityLayer) PostData(data []byte) (*DataShard, error) {
	// Compress data
	compressed := da.compressData(data)

	// Create shard
	shardID := uint64(len(da.DataShards)) + 1
	shard := &DataShard{
		ShardID:   shardID,
		Data:      compressed,
		Proof:     da.generateProof(compressed),
		Replicas:  []string{},
		Timestamp: time.Now(),
	}

	// Distribute to validators (3x redundancy)
	replicaCount := da.RedundancyFactor
	for i := 0; i < replicaCount && i < len(da.Validators); i++ {
		shard.Replicas = append(shard.Replicas, da.Validators[i])
	}

	da.DataShards[shardID] = shard

	originalSize := float64(len(data))
	compressedSize := float64(len(compressed))
	savings := (1 - compressedSize/originalSize) * 100

	fmt.Printf("💾 Data posted: shard #%d (%.0f%% compressed, %d replicas)\n",
		shardID, savings, len(shard.Replicas))

	return shard, nil
}

// Verify data availability
func (da *DataAvailabilityLayer) VerifyAvailability(shardID uint64) bool {
	shard, exists := da.DataShards[shardID]
	if !exists {
		return false
	}

	// Check if enough replicas are available
	availableReplicas := len(shard.Replicas)
	requiredReplicas := da.RedundancyFactor

	return availableReplicas >= requiredReplicas
}

func (da *DataAvailabilityLayer) compressData(data []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return data
	}
	if err := w.Close(); err != nil {
		return data
	}
	return buf.Bytes()
}

func (da *DataAvailabilityLayer) generateProof(data []byte) []byte {
	polynomial := dataToPolynomial(data)

	srs, err := getKZGSRS(len(polynomial))
	if err != nil {
		fmt.Printf("⚠️ KZG setup error: %v\n", err)
		return nil
	}

	commitment, err := kzg.Commit(polynomial, srs.Pk)
	if err != nil {
		fmt.Printf("⚠️ KZG commit error: %v\n", err)
		return nil
	}

	return commitment.Marshal()
}

func dataToPolynomial(data []byte) []fr.Element {
	if len(data) == 0 {
		return []fr.Element{fr.Element{}, fr.Element{}}
	}

	const chunkSize = 32
	polynomial := make([]fr.Element, 0, (len(data)+chunkSize-1)/chunkSize)

	for offset := 0; offset < len(data); offset += chunkSize {
		chunk := make([]byte, chunkSize)
		copy(chunk, data[offset:])
		var element fr.Element
		element.SetBytes(chunk)
		polynomial = append(polynomial, element)
	}

	if len(polynomial) < 2 {
		polynomial = append(polynomial, fr.Element{})
	}

	return polynomial
}

func getKZGSRS(size int) (*kzg.SRS, error) {
	if size < 2 {
		size = 2
	}

	key := uint64(size)
	if cached, ok := kzgSRSCache.Load(key); ok {
		return cached.(*kzg.SRS), nil
	}

	srs, err := kzg.NewSRS(uint64(size), big.NewInt(-1))
	if err != nil {
		return nil, err
	}

	kzgSRSCache.Store(key, srs)
	return srs, nil
}

// === MODULAR CHAIN METHODS ===

// Process transactions through all layers
func (mc *ModularChain) ProcessTransactions(txs []Transaction) {
	fmt.Printf("\n🔄 Processing %d transactions through modular architecture...\n", len(txs))

	// 1.Execution Layer - Parallel execution
	mc.ExecutionLayer.ExecuteParallel(txs)

	// 2.Extract tx hashes
	txHashes := make([]string, len(txs))
	for i, tx := range txs {
		txHashes[i] = tx.Hash
	}

	// 3.Settlement Layer - Batch and finalize
	batch := mc.SettlementLayer.CreateBatch(txHashes, "state_root_abc123")

	// 4.Data Availability Layer - Post data
	batchData := []byte(fmt.Sprintf("batch_%d_data", batch.BatchID))
	shard, _ := mc.DALayer.PostData(batchData)

	// 5.Consensus Layer - Finalize
	time.Sleep(mc.SettlementLayer.FinalizationTime)
	mc.SettlementLayer.FinalizeBatch(batch.BatchID)

	// 6.Verify DA
	daAvailable := mc.DALayer.VerifyAvailability(shard.ShardID)

	fmt.Printf("\n✅ Processing complete:")
	fmt.Printf("\n   Execution TPS: %.0f", mc.ExecutionLayer.ThroughputTPS)
	fmt.Printf("\n   Batch: #%d", batch.BatchID)
	fmt.Printf("\n   DA Shard: #%d (available: %v)", shard.ShardID, daAvailable)
	fmt.Printf("\n")
}

// Get modular architecture stats
func (mc *ModularChain) GetStats() map[string]interface{} {
	return map[string]interface{}{
		"execution": map[string]interface{}{
			"executors":      len(mc.ExecutionLayer.Executors),
			"throughput_tps": mc.ExecutionLayer.ThroughputTPS,
			"executed_txs":   len(mc.ExecutionLayer.ExecutedTxs),
		},
		"settlement": map[string]interface{}{
			"batches":           len(mc.SettlementLayer.Batches),
			"batch_size":        mc.SettlementLayer.BatchSize,
			"finalization_time": mc.SettlementLayer.FinalizationTime.String(),
		},
		"data_availability": map[string]interface{}{
			"shards":            len(mc.DALayer.DataShards),
			"redundancy":        mc.DALayer.RedundancyFactor,
			"compression_ratio": fmt.Sprintf("%.0f%%", (1-mc.DALayer.CompressionRatio)*100),
		},
		"consensus": map[string]interface{}{
			"validators":    len(mc.ConsensusLayer.Validators),
			"current_block": mc.ConsensusLayer.CurrentBlock,
			"type":          mc.ConsensusLayer.ConsensusType,
		},
	}
}
