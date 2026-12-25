package kms

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// Encrypted export (wallet-app v2 format: scrypt + AES-256-GCM) only
// decrypts with the correct password; wrong password and tampering
// are rejected; no mnemonic or seed material appears in the file.
func TestEncryptedExportImport(t *testing.T) {
	wallet, err := WalletFromMnemonic(testMnemonic, Options{})
	if err != nil {
		t.Fatal(err)
	}
	const password = "correct horse battery staple"
	exported, err := wallet.ExportEncrypted(password)
	if err != nil {
		t.Fatal(err)
	}

	// Format shape matches wallet-app v2.
	var raw map[string]any
	if err := json.Unmarshal(exported, &raw); err != nil {
		t.Fatal(err)
	}
	if warning, ok := raw["warning"].(string); !ok || !strings.HasPrefix(warning, "Encrypted ZaraX keyfile") {
		t.Error("keyfile warning does not use ZaraX branding")
	}
	if raw["version"] != float64(2) || raw["address"] != wallet.Address() {
		t.Errorf("keyfile header = version %v address %v", raw["version"], raw["address"])
	}
	if !strings.Contains(string(exported), `"name": "scrypt"`) ||
		!strings.Contains(string(exported), `"name": "aes-256-gcm"`) {
		t.Error("keyfile does not declare scrypt + aes-256-gcm")
	}
	// No secret material in the file: no mnemonic words, no seed hex.
	if strings.Contains(string(exported), "abandon") {
		t.Error("keyfile contains mnemonic material")
	}
	if strings.Contains(string(exported), hex.EncodeToString(wallet.privateKey.Seed())) {
		t.Error("keyfile contains the plaintext seed")
	}

	// Correct password restores the same wallet.
	imported, err := ImportEncrypted(exported, password)
	if err != nil {
		t.Fatal(err)
	}
	if imported.Address() != wallet.Address() ||
		!bytes.Equal(imported.PublicKey(), wallet.PublicKey()) {
		t.Error("import did not reproduce keys/address")
	}
	msg := []byte("keyfile roundtrip")
	if !Verify(imported.PublicKey(), msg, imported.Sign(msg)) {
		t.Error("imported wallet cannot sign verifiably")
	}

	// Wrong / empty password rejected.
	if _, err := ImportEncrypted(exported, "wrong password"); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := ImportEncrypted(exported, ""); err == nil {
		t.Error("empty password accepted on import")
	}
	if _, err := wallet.ExportEncrypted(""); err == nil {
		t.Error("empty password accepted on export")
	}

	// Tampered ciphertext rejected (flip one hex digit).
	var kf keyfile
	if err := json.Unmarshal(exported, &kf); err != nil {
		t.Fatal(err)
	}
	tampered := kf
	ct := []byte(tampered.Cipher.Ciphertext)
	if ct[0] == '0' {
		ct[0] = '1'
	} else {
		ct[0] = '0'
	}
	tampered.Cipher.Ciphertext = string(ct)
	tamperedJSON, _ := json.Marshal(tampered)
	if _, err := ImportEncrypted(tamperedJSON, password); err == nil {
		t.Error("tampered ciphertext accepted")
	}

	// Swapped address metadata rejected (bound as GCM AAD).
	swapped := kf
	other, _, err := NewWallet(Options{Words: 12})
	if err != nil {
		t.Fatal(err)
	}
	swapped.Address = other.Address()
	swappedJSON, _ := json.Marshal(swapped)
	if _, err := ImportEncrypted(swappedJSON, password); err == nil {
		t.Error("address-swapped keyfile accepted")
	}

	// Hostile scrypt parameters refused before allocation.
	hostile := kf
	hostile.KDF.N = 1 << 30
	hostileJSON, _ := json.Marshal(hostile)
	if _, err := ImportEncrypted(hostileJSON, password); err == nil {
		t.Error("out-of-range scrypt parameters accepted")
	}

	// Two exports of the same wallet differ (random salt + IV).
	again, err := wallet.ExportEncrypted(password)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(exported, again) {
		t.Error("two exports are identical: salt/IV not random")
	}
}
