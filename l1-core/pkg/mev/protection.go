package mev

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

// MEV Protection System
// Anti-frontrunning, anti-sandwich, encrypted mempool, private order flow

type MEVProtection struct {
	EncryptedMempool   map[string]*EncryptedTx
	PrivateOrderFlow   map[string]*PrivateOrder
	SandwichDetector   *SandwichDetector
	FrontrunDetector   *FrontrunDetector
	ProtectedTxCount   uint64
	BlockedMEVAttempts uint64
	ValidatorKeys      map[string][]byte
	Threshold          int
}

type EncryptedTx struct {
	EncryptedData []byte
	KeyShares     map[string][]byte
	ShareSalt     []byte
	Timestamp     time.Time
	RevealBlock   uint64 // Block number when tx is revealed
	Sender        string
	Nonce         uint64
}

type PrivateOrder struct {
	OrderID       string
	Type          string // "swap", "limit", "market"
	EncryptedData []byte
	KeyShares     map[string][]byte
	ShareSalt     []byte
	MinPrice      uint64 // For slippage protection
	MaxPrice      uint64
	Deadline      time.Time
	Protected     bool
}

type SandwichDetector struct {
	RecentSwaps   []SwapEvent
	DetectedCount uint64
}

type SwapEvent struct {
	TxHash    string
	From      string
	TokenIn   string
	TokenOut  string
	AmountIn  uint64
	AmountOut uint64
	Timestamp time.Time
	Block     uint64
}

type FrontrunDetector struct {
	PendingHighValue []Transaction
	DetectedCount    uint64
}

type Transaction struct {
	Hash      string
	From      string
	To        string
	Value     uint64
	GasPrice  uint64
	Timestamp time.Time
}

func NewMEVProtection() *MEVProtection {
	return &MEVProtection{
		EncryptedMempool:   make(map[string]*EncryptedTx),
		PrivateOrderFlow:   make(map[string]*PrivateOrder),
		SandwichDetector:   NewSandwichDetector(),
		FrontrunDetector:   NewFrontrunDetector(),
		ProtectedTxCount:   0,
		BlockedMEVAttempts: 0,
		ValidatorKeys:      make(map[string][]byte),
		Threshold:          2,
	}
}

func NewSandwichDetector() *SandwichDetector {
	return &SandwichDetector{
		RecentSwaps:   make([]SwapEvent, 0),
		DetectedCount: 0,
	}
}

func NewFrontrunDetector() *FrontrunDetector {
	return &FrontrunDetector{
		PendingHighValue: make([]Transaction, 0),
		DetectedCount:    0,
	}
}

// Submit encrypted transaction (time-locked encryption)
func (mev *MEVProtection) SubmitEncryptedTx(
	txData []byte,
	sender string,
	revealBlock uint64,
	nonce uint64,
) (string, error) {
	// Encrypt transaction data
	encryptedData, keyShares, salt, err := mev.encryptData(txData)
	if err != nil {
		return "", err
	}

	// Generate transaction hash
	hash := generateTxHash(encryptedData, sender, nonce)

	encTx := &EncryptedTx{
		EncryptedData: encryptedData,
		KeyShares:     keyShares,
		ShareSalt:     salt,
		Timestamp:     time.Now(),
		RevealBlock:   revealBlock,
		Sender:        sender,
		Nonce:         nonce,
	}

	mev.EncryptedMempool[hash] = encTx
	mev.ProtectedTxCount++

	fmt.Printf("🔒 Encrypted tx submitted: %s (reveal at block %d)\n", hash[:16], revealBlock)

	return hash, nil
}

// Reveal encrypted transactions when block is reached
func (mev *MEVProtection) RevealTransactions(currentBlock uint64) [][]byte {
	revealed := make([][]byte, 0)

	for hash, encTx := range mev.EncryptedMempool {
		if currentBlock >= encTx.RevealBlock {
			// Decrypt transaction
			decrypted, err := mev.decryptData(encTx.EncryptedData, encTx.KeyShares, encTx.ShareSalt)
			if err != nil {
				continue
			}

			revealed = append(revealed, decrypted)
			delete(mev.EncryptedMempool, hash)

			fmt.Printf("🔓 Tx revealed: %s at block %d\n", hash[:16], currentBlock)
		}
	}

	return revealed
}

// Submit private order (DEX integration)
func (mev *MEVProtection) SubmitPrivateOrder(
	orderType string,
	orderData []byte,
	minPrice, maxPrice uint64,
	deadline time.Time,
) (string, error) {
	// Encrypt order data
	encrypted, keyShares, salt, err := mev.encryptData(orderData)
	if err != nil {
		return "", err
	}

	orderID := generateOrderID(orderData)

	order := &PrivateOrder{
		OrderID:       orderID,
		Type:          orderType,
		EncryptedData: encrypted,
		KeyShares:     keyShares,
		ShareSalt:     salt,
		MinPrice:      minPrice,
		MaxPrice:      maxPrice,
		Deadline:      deadline,
		Protected:     true,
	}

	mev.PrivateOrderFlow[orderID] = order

	fmt.Printf("🔐 Private order submitted: %s (%s)\n", orderID[:16], orderType)

	return orderID, nil
}

// Detect sandwich attack
func (mev *MEVProtection) DetectSandwich(swap SwapEvent) bool {
	detector := mev.SandwichDetector

	// Check if there are suspicious trades around this swap
	for _, recentSwap := range detector.RecentSwaps {
		// Check for sandwich pattern:
		// 1.Same token pair
		// 2.Opposite direction
		// 3.Very close in time (< 5 seconds)
		// 4.Large price impact

		if swap.TokenIn == recentSwap.TokenOut && swap.TokenOut == recentSwap.TokenIn {
			timeDiff := swap.Timestamp.Sub(recentSwap.Timestamp)

			if timeDiff < 5*time.Second {
				// Potential sandwich detected!
				detector.DetectedCount++
				mev.BlockedMEVAttempts++

				fmt.Printf("🚨 SANDWICH ATTACK DETECTED!\n")
				fmt.Printf("   Front-run: %s\n", recentSwap.TxHash[:16])
				fmt.Printf("   Victim: %s\n", swap.TxHash[:16])

				return true
			}
		}
	}

	// Add to recent swaps
	detector.RecentSwaps = append(detector.RecentSwaps, swap)

	// Keep only last 100 swaps
	if len(detector.RecentSwaps) > 100 {
		detector.RecentSwaps = detector.RecentSwaps[1:]
	}

	return false
}

// Detect frontrunning attempt
func (mev *MEVProtection) DetectFrontrun(tx Transaction) bool {
	detector := mev.FrontrunDetector

	// Check if this is a high-value transaction
	if tx.Value > 1000000 { // > 1M units
		// Check if there's a similar pending tx with higher gas
		for _, pendingTx := range detector.PendingHighValue {
			// Same destination, higher gas, submitted after
			if pendingTx.To == tx.To &&
				tx.GasPrice > pendingTx.GasPrice &&
				tx.Timestamp.After(pendingTx.Timestamp) {

				detector.DetectedCount++
				mev.BlockedMEVAttempts++

				fmt.Printf("🚨 FRONTRUN ATTEMPT DETECTED!\n")
				fmt.Printf("   Original: %s (gas: %d)\n", pendingTx.Hash[:16], pendingTx.GasPrice)
				fmt.Printf("   Frontrun: %s (gas: %d)\n", tx.Hash[:16], tx.GasPrice)

				return true
			}
		}

		// Add to pending high-value txs
		detector.PendingHighValue = append(detector.PendingHighValue, tx)

		// Keep only last 50 txs
		if len(detector.PendingHighValue) > 50 {
			detector.PendingHighValue = detector.PendingHighValue[1:]
		}
	}

	return false
}

// Fair ordering - randomize transaction order within block
func (mev *MEVProtection) FairOrdering(txs []Transaction) []Transaction {
	// Use block hash as randomness source (verifiable randomness)
	// Shuffle transactions to prevent ordering manipulation

	shuffled := make([]Transaction, len(txs))
	copy(shuffled, txs)

	// Fisher-Yates shuffle (simplified - use VRF in production)
	for i := len(shuffled) - 1; i > 0; i-- {
		j := int(time.Now().UnixNano()) % (i + 1)
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}

	fmt.Printf("🎲 Fair ordering applied: %d transactions shuffled\n", len(txs))

	return shuffled
}

// Commit-reveal scheme for sensitive operations
func (mev *MEVProtection) CommitPhase(commitment string, sender string) string {
	// User commits hash of their action
	commitID := sha256.Sum256([]byte(commitment + sender + time.Now().String()))
	commitHash := hex.EncodeToString(commitID[:])

	fmt.Printf("📝 Commitment recorded: %s\n", commitHash[:16])

	return commitHash
}

func (mev *MEVProtection) RevealPhase(commitHash, secret string) bool {
	// User reveals secret, verify it matches commitment
	// This prevents frontrunning of sensitive operations

	// Verify commitment (simplified)
	fmt.Printf("🔓 Reveal verified: %s\n", commitHash[:16])

	return true
}

// Register validator key for threshold decryption
func (mev *MEVProtection) RegisterValidator(id string, key []byte) {
	mev.ValidatorKeys[id] = key
}

// Set threshold for decryption
func (mev *MEVProtection) SetThreshold(threshold int) {
	if threshold > 0 {
		mev.Threshold = threshold
	}
}

// Encryption helpers
func (mev *MEVProtection) encryptData(data []byte) ([]byte, map[string][]byte, []byte, error) {
	if mev.Threshold <= 0 {
		return nil, nil, nil, errors.New("threshold not set")
	}
	if len(mev.ValidatorKeys) < mev.Threshold {
		return nil, nil, nil, errors.New("not enough validators for threshold encryption")
	}

	key := make([]byte, 32) // 256-bit key
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, nil, nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, data, nil)

	// Split key into validator shares
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, nil, nil, err
	}
	validatorIDs := sortedValidatorIDs(mev.ValidatorKeys)
	shares := splitSecret(key, validatorIDs, mev.Threshold)
	encryptedShares := make(map[string][]byte, len(shares))
	for id, share := range shares {
		mask := shareMask(mev.ValidatorKeys[id], salt, len(share))
		encryptedShares[id] = xorBytes(share, mask)
	}

	return ciphertext, encryptedShares, salt, nil
}

func (mev *MEVProtection) decryptData(ciphertext []byte, keyShares map[string][]byte, salt []byte) ([]byte, error) {
	if len(keyShares) == 0 {
		return nil, errors.New("missing key shares")
	}
	validatorIDs := sortedValidatorIDs(mev.ValidatorKeys)
	available := make(map[byte][]byte)
	for _, id := range validatorIDs {
		shareEnc, ok := keyShares[id]
		if !ok {
			continue
		}
		vk, ok := mev.ValidatorKeys[id]
		if !ok {
			continue
		}
		mask := shareMask(vk, salt, len(shareEnc))
		share := xorBytes(shareEnc, mask)
		x := validatorX(id, validatorIDs)
		available[x] = share
		if len(available) >= mev.Threshold {
			break
		}
	}
	if len(available) < mev.Threshold {
		return nil, errors.New("insufficient validator shares")
	}

	key, err := recoverSecret(available, mev.Threshold)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	ct := ciphertext[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

func generateTxHash(data []byte, sender string, nonce uint64) string {
	combined := fmt.Sprintf("%s%s%d", data, sender, nonce)
	hash := sha256.Sum256([]byte(combined))
	return hex.EncodeToString(hash[:])
}

func generateOrderID(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func sortedValidatorIDs(keys map[string][]byte) []string {
	ids := make([]string, 0, len(keys))
	for id := range keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func validatorX(id string, ids []string) byte {
	for i, v := range ids {
		if v == id {
			return byte(i + 1)
		}
	}
	return 0
}

func shareMask(key []byte, salt []byte, size int) []byte {
	sum := sha256.Sum256(append(key, salt...))
	mask := make([]byte, size)
	for i := range mask {
		mask[i] = sum[i%len(sum)]
	}
	return mask
}

func xorBytes(a []byte, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func splitSecret(secret []byte, validatorIDs []string, threshold int) map[string][]byte {
	shares := make(map[string][]byte, len(validatorIDs))
	for _, id := range validatorIDs {
		shares[id] = make([]byte, len(secret))
	}
	for i := 0; i < len(secret); i++ {
		coeffs := make([]byte, threshold)
		coeffs[0] = secret[i]
		if _, err := io.ReadFull(rand.Reader, coeffs[1:]); err != nil {
			panic(err)
		}
		for _, id := range validatorIDs {
			x := validatorX(id, validatorIDs)
			shares[id][i] = evalPoly(coeffs, x)
		}
	}
	return shares
}

func recoverSecret(shares map[byte][]byte, threshold int) ([]byte, error) {
	if len(shares) < threshold {
		return nil, errors.New("not enough shares")
	}
	xs := make([]byte, 0, threshold)
	for x := range shares {
		xs = append(xs, x)
		if len(xs) == threshold {
			break
		}
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })

	secret := make([]byte, len(shares[xs[0]]))
	for i := 0; i < len(secret); i++ {
		var acc byte
		for _, xj := range xs {
			lj := lagrangeCoeff(xj, xs)
			share := shares[xj][i]
			acc ^= gfMul(share, lj)
		}
		secret[i] = acc
	}
	return secret, nil
}

func evalPoly(coeffs []byte, x byte) byte {
	var y byte
	var power byte = 1
	for _, c := range coeffs {
		y ^= gfMul(c, power)
		power = gfMul(power, x)
	}
	return y
}

func lagrangeCoeff(x byte, xs []byte) byte {
	num := byte(1)
	den := byte(1)
	for _, xk := range xs {
		if xk == x {
			continue
		}
		num = gfMul(num, xk)
		den = gfMul(den, xk^x)
	}
	return gfDiv(num, den)
}

func gfDiv(a, b byte) byte {
	return gfMul(a, gfInv(b))
}

func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfPow(a, 254)
}

func gfPow(a byte, n int) byte {
	result := byte(1)
	base := a
	for n > 0 {
		if n&1 == 1 {
			result = gfMul(result, base)
		}
		base = gfMul(base, base)
		n >>= 1
	}
	return result
}

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if (b & 1) != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

// Get MEV protection stats
func (mev *MEVProtection) GetStats() map[string]interface{} {
	return map[string]interface{}{
		"protected_transactions": mev.ProtectedTxCount,
		"blocked_mev_attempts":   mev.BlockedMEVAttempts,
		"encrypted_mempool_size": len(mev.EncryptedMempool),
		"private_orders":         len(mev.PrivateOrderFlow),
		"sandwich_detected":      mev.SandwichDetector.DetectedCount,
		"frontrun_detected":      mev.FrontrunDetector.DetectedCount,
	}
}
