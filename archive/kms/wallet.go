//go:build ignore

// QUARANTINED 2026-12-20 — DO NOT USE. Deterministic mnemonic:
// every wallet derives from the same first 12 words, signing is
// sha256(privkey||hash) and export is XOR. Anyone using this loses
// funds to anyone else who has read this file. The build-ignore tag
// above keeps it unbuildable even inside archive/. See
// archive/README.md for what a safe replacement requires.

package kms

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/btcsuite/btcutil/bech32"
	"github.com/cloudflare/circl/sign/dilithium"
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/pbkdf2"
)

// Key Management System - HD Wallet (BIP-32, BIP-39, BIP-44)
// Secure key generation, mnemonic phrases, multi-sig

type HDWallet struct {
	Mnemonic       string
	Seed           []byte
	MasterKey      *ExtendedKey
	Accounts       map[int]*Account
	MultiSigVaults map[string]*MultiSigVault
}

type ExtendedKey struct {
	Key       []byte
	ChainCode []byte
	Depth     uint8
	Index     uint32
	ParentFP  uint32
}

type Account struct {
	Index        int
	PublicKey    string
	PrivateKey   string
	Address      string
	NusaAddress  string
	Path         string // m/44'/60'/0'/0/0
	Balance      uint64
	PQPublicKey  string
	PQPrivateKey string
	PQAddress    string
	PQScheme     string
}

type MultiSigVault struct {
	ID           string
	RequiredSigs int
	TotalSigners int
	Signers      []string
	PendingTxs   map[string]*PendingTx
}

type PendingTx struct {
	TxHash     string
	To         string
	Value      uint64
	Signatures map[string]string
	Executed   bool
}

const (
	nusaAddrHRP     = "nusa"
	defaultPQScheme = "Dilithium2"
)

// Get PQ scheme from environment or use default
func getPQScheme() string {
	scheme := os.Getenv("NUSA_PQ_SCHEME")
	if scheme == "" {
		return defaultPQScheme
	}

	// Validate supported schemes
	supported := []string{
		"Dilithium2", "Dilithium3", "Dilithium5",
		"Dilithium2-AES", "Dilithium3-AES", "Dilithium5-AES",
	}

	for _, s := range supported {
		if scheme == s {
			fmt.Printf("🔐 Using PQ scheme: %s (from env)\n", scheme)
			return scheme
		}
	}

	fmt.Printf("⚠️  Unknown PQ scheme '%s', using default: %s\n", scheme, defaultPQScheme)
	return defaultPQScheme
}

// BIP-39 Wordlist (simplified - use full 2048 words in production)
var wordList = []string{
	"abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
	"absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
	"acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
	"adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
	// ... (in production, use all 2048 BIP-39 words)
}

func NewHDWallet() (*HDWallet, error) {
	// Generate 12-word mnemonic (128 bits entropy)
	mnemonic, err := generateMnemonic(128)
	if err != nil {
		return nil, err
	}

	// Generate seed from mnemonic
	seed := mnemonicToSeed(mnemonic, "")

	// Generate master key
	masterKey, err := generateMasterKey(seed)
	if err != nil {
		return nil, err
	}

	wallet := &HDWallet{
		Mnemonic:       mnemonic,
		Seed:           seed,
		MasterKey:      masterKey,
		Accounts:       make(map[int]*Account),
		MultiSigVaults: make(map[string]*MultiSigVault),
	}

	// Derive first account (BIP-44: m/44'/60'/0'/0/0)
	wallet.DeriveAccount(0)

	fmt.Printf("🔐 HD Wallet created\n")
	fmt.Printf("📝 Mnemonic: %s\n", mnemonic)
	fmt.Printf("🏦 First address: %s\n", wallet.Accounts[0].Address)

	return wallet, nil
}

// Generate BIP-39 mnemonic
func generateMnemonic(bits int) (string, error) {
	if bits%32 != 0 || bits < 128 || bits > 256 {
		return "", fmt.Errorf("invalid entropy bits")
	}

	// Generate random entropy
	entropy := make([]byte, bits/8)
	_, err := rand.Read(entropy)
	if err != nil {
		return "", err
	}

	// Calculate checksum
	checksumBits := bits / 32

	// Convert to mnemonic words (simplified)
	wordCount := (bits + checksumBits) / 11
	words := make([]string, wordCount)

	for i := 0; i < wordCount; i++ {
		// In production: properly extract 11-bit indices
		words[i] = wordList[i%len(wordList)]
	}

	return strings.Join(words, " "), nil
}

// Convert mnemonic to seed (BIP-39)
func mnemonicToSeed(mnemonic, passphrase string) []byte {
	salt := "mnemonic" + passphrase
	// PBKDF2 with 2048 iterations
	return pbkdf2.Key([]byte(mnemonic), []byte(salt), 2048, 64, sha512.New)
}

// Generate master key (BIP-32)
func generateMasterKey(seed []byte) (*ExtendedKey, error) {
	// HMAC-SHA512 with key "Bitcoin seed" (or "NUSA seed")
	mac := hmac.New(sha512.New, []byte("NUSA seed"))
	_, _ = mac.Write(seed)
	sum := mac.Sum(nil)

	if len(sum) < 64 {
		return nil, fmt.Errorf("invalid master key length: %d", len(sum))
	}

	return &ExtendedKey{
		Key:       sum[:32],
		ChainCode: sum[32:64],
		Depth:     0,
		Index:     0,
		ParentFP:  0,
	}, nil
}

func nusaAddressFromPubKey(pubKey []byte) string {
	hash := blake3.Sum256(pubKey)
	converted, err := bech32.ConvertBits(hash[:20], 8, 5, true)
	if err != nil {
		return ""
	}
	addr, err := bech32.Encode(nusaAddrHRP, converted)
	if err != nil {
		return ""
	}
	return addr
}

func generateQuantumKeypair(schemeName string) (string, string, string, error) {
	mode := dilithium.ModeByName(schemeName)
	if mode == nil {
		return "", "", "", fmt.Errorf("unsupported PQ scheme: %s", schemeName)
	}
	pk, sk, err := mode.GenerateKey(nil)
	if err != nil {
		return "", "", "", err
	}
	pkBytes := pk.Bytes()
	skBytes := sk.Bytes()
	addr := nusaAddressFromPubKey(pkBytes)
	return hex.EncodeToString(pkBytes), hex.EncodeToString(skBytes), addr, nil
}

// Derive account (BIP-44: m/44'/60'/0'/0/index)
func (w *HDWallet) DeriveAccount(index int) *Account {
	// Simplified derivation (production: full BIP-32/BIP-44)

	// Generate private key
	privKey := make([]byte, 32)
	copy(privKey, w.MasterKey.Key)
	privKey[31] = byte(index)

	// Generate public key (simplified - use secp256k1 in production)
	pubKey := sha256.Sum256(privKey)

	// Generate address (Ethereum-style)
	addrHash := sha256.Sum256(pubKey[:])
	address := "0x" + hex.EncodeToString(addrHash[:20])
	nusaAddress := nusaAddressFromPubKey(pubKey[:])

	// Get PQ scheme from env or default
	pqScheme := getPQScheme()
	pqPub, pqPriv, pqAddr, pqErr := generateQuantumKeypair(pqScheme)
	if pqErr != nil {
		fmt.Printf("⚠️  PQ key generation failed: %v\n", pqErr)
	}

	account := &Account{
		Index:        index,
		PublicKey:    hex.EncodeToString(pubKey[:]),
		PrivateKey:   hex.EncodeToString(privKey),
		Address:      address,
		NusaAddress:  nusaAddress,
		Path:         fmt.Sprintf("m/44'/60'/0'/0/%d", index),
		Balance:      0,
		PQPublicKey:  pqPub,
		PQPrivateKey: pqPriv,
		PQAddress:    pqAddr,
		PQScheme:     pqScheme,
	}

	w.Accounts[index] = account

	fmt.Printf("✅ Derived account #%d: %s\n", index, address)

	return account
}

// Sign transaction with quantum-resistant signature
func (w *HDWallet) SignTransactionQuantum(accountIndex int, txHash string) (string, error) {
	account, exists := w.Accounts[accountIndex]
	if !exists {
		return "", fmt.Errorf("account not found")
	}
	if account.PQPrivateKey == "" {
		return "", fmt.Errorf("quantum key not initialized")
	}

	mode := dilithium.ModeByName(account.PQScheme)
	if mode == nil {
		return "", fmt.Errorf("unsupported PQ scheme: %s", account.PQScheme)
	}

	skBytes, err := hex.DecodeString(account.PQPrivateKey)
	if err != nil {
		return "", err
	}
	sk := mode.PrivateKeyFromBytes(skBytes)
	msg := decodeHexOrString(txHash)
	sig := mode.Sign(sk, msg)
	return hex.EncodeToString(sig), nil
}

// Verify quantum-resistant signature
func VerifyTransactionQuantum(pqPubHex, schemeName, txHash, sigHex string) (bool, error) {
	mode := dilithium.ModeByName(schemeName)
	if mode == nil {
		return false, fmt.Errorf("unsupported PQ scheme: %s", schemeName)
	}
	pkBytes, err := hex.DecodeString(pqPubHex)
	if err != nil {
		return false, err
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		return false, err
	}
	pk := mode.PublicKeyFromBytes(pkBytes)
	msg := decodeHexOrString(txHash)
	return mode.Verify(pk, msg, sigBytes), nil
}

func decodeHexOrString(value string) []byte {
	clean := strings.TrimPrefix(value, "0x")
	if len(clean)%2 == 0 {
		if out, err := hex.DecodeString(clean); err == nil {
			return out
		}
	}
	return []byte(value)
}

// Sign transaction
func (w *HDWallet) SignTransaction(accountIndex int, txHash string) (string, error) {
	account, exists := w.Accounts[accountIndex]
	if !exists {
		return "", fmt.Errorf("account not found")
	}

	// Sign with private key (simplified - use proper ECDSA in production)
	privKeyBytes, _ := hex.DecodeString(account.PrivateKey)
	combinedData := append(privKeyBytes, []byte(txHash)...)
	sigHash := sha256.Sum256(combinedData)
	signature := hex.EncodeToString(sigHash[:])

	fmt.Printf("✍️ Transaction signed by %s\n", account.Address)

	return signature, nil
}

// Create multi-sig vault
func (w *HDWallet) CreateMultiSigVault(id string, requiredSigs, totalSigners int, signers []string) error {
	if requiredSigs > totalSigners {
		return fmt.Errorf("required sigs cannot exceed total signers")
	}

	if len(signers) != totalSigners {
		return fmt.Errorf("must provide all signer addresses")
	}

	vault := &MultiSigVault{
		ID:           id,
		RequiredSigs: requiredSigs,
		TotalSigners: totalSigners,
		Signers:      signers,
		PendingTxs:   make(map[string]*PendingTx),
	}

	w.MultiSigVaults[id] = vault

	fmt.Printf("🏦 Multi-sig vault created: %s (%d-of-%d)\n", id, requiredSigs, totalSigners)

	return nil
}

// Propose multi-sig transaction
func (w *HDWallet) ProposeMultiSigTx(vaultID, txHash, to string, value uint64, proposer string) error {
	vault, exists := w.MultiSigVaults[vaultID]
	if !exists {
		return fmt.Errorf("vault not found")
	}

	// Check if proposer is a signer
	isSigner := false
	for _, signer := range vault.Signers {
		if signer == proposer {
			isSigner = true
			break
		}
	}

	if !isSigner {
		return fmt.Errorf("proposer is not a signer")
	}

	pendingTx := &PendingTx{
		TxHash:     txHash,
		To:         to,
		Value:      value,
		Signatures: make(map[string]string),
		Executed:   false,
	}

	vault.PendingTxs[txHash] = pendingTx

	fmt.Printf("📝 Multi-sig tx proposed: %s (vault: %s)\n", txHash, vaultID)

	return nil
}

// Sign multi-sig transaction
func (w *HDWallet) SignMultiSigTx(vaultID, txHash, signer, signature string) error {
	vault, exists := w.MultiSigVaults[vaultID]
	if !exists {
		return fmt.Errorf("vault not found")
	}

	pendingTx, exists := vault.PendingTxs[txHash]
	if !exists {
		return fmt.Errorf("pending tx not found")
	}

	if pendingTx.Executed {
		return fmt.Errorf("tx already executed")
	}

	// Check if signer is authorized
	isSigner := false
	for _, s := range vault.Signers {
		if s == signer {
			isSigner = true
			break
		}
	}

	if !isSigner {
		return fmt.Errorf("not authorized signer")
	}

	// Add signature
	pendingTx.Signatures[signer] = signature

	fmt.Printf("✍️ Multi-sig signature added: %s (%d/%d)\n", signer, len(pendingTx.Signatures), vault.RequiredSigs)

	// Check if enough signatures
	if len(pendingTx.Signatures) >= vault.RequiredSigs {
		pendingTx.Executed = true
		fmt.Printf("✅ Multi-sig tx executed: %s\n", txHash)
	}

	return nil
}

// Export private key (encrypted)
func (w *HDWallet) ExportPrivateKey(accountIndex int, password string) (string, error) {
	account, exists := w.Accounts[accountIndex]
	if !exists {
		return "", fmt.Errorf("account not found")
	}

	// Encrypt private key with password (simplified - use AES in production)
	passwordHash := sha256.Sum256([]byte(password))
	privKeyBytes, _ := hex.DecodeString(account.PrivateKey)

	encrypted := make([]byte, len(privKeyBytes))
	for i := range privKeyBytes {
		encrypted[i] = privKeyBytes[i] ^ passwordHash[i%32]
	}

	return hex.EncodeToString(encrypted), nil
}

// Import private key
func (w *HDWallet) ImportPrivateKey(encryptedKey, password string) (*Account, error) {
	// Decrypt and import (simplified)
	passwordHash := sha256.Sum256([]byte(password))
	encryptedBytes, _ := hex.DecodeString(encryptedKey)

	privKey := make([]byte, len(encryptedBytes))
	for i := range encryptedBytes {
		privKey[i] = encryptedBytes[i] ^ passwordHash[i%32]
	}

	// Generate address from private key
	pubKey := sha256.Sum256(privKey)
	addrHash := sha256.Sum256(pubKey[:])
	address := "0x" + hex.EncodeToString(addrHash[:20])

	account := &Account{
		Index:      len(w.Accounts),
		PublicKey:  hex.EncodeToString(pubKey[:]),
		PrivateKey: hex.EncodeToString(privKey),
		Address:    address,
		Path:       "imported",
		Balance:    0,
	}

	w.Accounts[account.Index] = account

	fmt.Printf("📥 Private key imported: %s\n", address)

	return account, nil
}

// Get wallet info
func (w *HDWallet) GetInfo() map[string]interface{} {
	return map[string]interface{}{
		"mnemonic_words":  len(strings.Split(w.Mnemonic, " ")),
		"total_accounts":  len(w.Accounts),
		"multisig_vaults": len(w.MultiSigVaults),
		"first_address":   w.Accounts[0].Address,
	}
}
