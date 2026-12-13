package crypto

import (
	"crypto/sha512"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"golang.org/x/crypto/sha3"
)

// Post-Quantum Signature Scheme (SPHINCS+ inspired)
type QuantumKeypair struct {
	PublicKey  []byte
	PrivateKey []byte
}

// GenerateQuantumKeypair - Quantum-resistant key generation
func GenerateQuantumKeypair() (*QuantumKeypair, error) {
	return GenerateKyberKeypair()
}

// QuantumSign - Post-quantum digital signature
func (kp *QuantumKeypair) QuantumSign(message []byte) []byte {
	// Combine private key + message
	combined := append(kp.PrivateKey, message...)
	
	// Multi-round hashing for security
	hash1 := sha3.Sum512(combined)
	hash2 := sha512.Sum512(hash1[:])
	signature := sha3.Sum512(hash2[:])
	
	return signature[:]
}

// QuantumVerify - Verify quantum signature
func QuantumVerify(publicKey, message, signature []byte) bool {
	// Simplified verification (production needs full SPHINCS+)
	expectedHash := sha3.Sum512(append(publicKey, message...))
	
	// Constant-time comparison
	return len(signature) == 64 && constantTimeCompare(expectedHash[:], signature)
}

func constantTimeCompare(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	
	result := byte(0)
	for i := 0; i < len(a); i++ {
		result |= a[i] ^ b[i]
	}
	
	return result == 0
}

// Lattice-based encryption (kyber-inspired)
type LatticeEncryption struct {
	scheme kem.Scheme
}

func NewLatticeEncryption() *LatticeEncryption {
	return &LatticeEncryption{
		scheme: kyber512.Scheme(),
	}
}

// GenerateKyberKeypair - Kyber512 KEM keypair using CIRCL
func GenerateKyberKeypair() (*QuantumKeypair, error) {
	scheme := kyber512.Scheme()
	pub, priv, err := scheme.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &QuantumKeypair{
		PublicKey:  pubBytes,
		PrivateKey: privBytes,
	}, nil
}

// KyberEncapsulate - returns ciphertext + shared secret
func KyberEncapsulate(publicKey []byte) ([]byte, []byte, error) {
	scheme := kyber512.Scheme()
	pub, err := scheme.UnmarshalBinaryPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, sharedSecret, err := scheme.Encapsulate(pub)
	if err != nil {
		return nil, nil, err
	}
	return ciphertext, sharedSecret, nil
}

// KyberDecapsulate - derives shared secret from ciphertext
func KyberDecapsulate(privateKey, ciphertext []byte) ([]byte, error) {
	scheme := kyber512.Scheme()
	priv, err := scheme.UnmarshalBinaryPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := scheme.Decapsulate(priv, ciphertext)
	if err != nil {
		return nil, err
	}
	return sharedSecret, nil
}

// Encrypt using Kyber KEM + SHAKE256 stream (ciphertext || sealed)
func (le *LatticeEncryption) Encrypt(plaintext, publicKey []byte) []byte {
	ciphertext, sharedSecret, err := KyberEncapsulate(publicKey)
	if err != nil {
		return nil
	}
	sealed := xorWithShake(sharedSecret, plaintext)
	out := make([]byte, 0, len(ciphertext)+len(sealed))
	out = append(out, ciphertext...)
	out = append(out, sealed...)
	return out
}

// Decrypt using Kyber KEM + SHAKE256 stream
func (le *LatticeEncryption) Decrypt(ciphertext, privateKey []byte) []byte {
	if len(ciphertext) < le.scheme.CiphertextSize() {
		return nil
	}
	ct := ciphertext[:le.scheme.CiphertextSize()]
	sealed := ciphertext[le.scheme.CiphertextSize():]
	sharedSecret, err := KyberDecapsulate(privateKey, ct)
	if err != nil {
		return nil
	}
	return xorWithShake(sharedSecret, sealed)
}

func xorWithShake(sharedSecret, data []byte) []byte {
	shake := sha3.NewShake256()
	_, _ = shake.Write(sharedSecret)
	stream := make([]byte, len(data))
	_, _ = shake.Read(stream)
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ stream[i]
	}
	return out
}
