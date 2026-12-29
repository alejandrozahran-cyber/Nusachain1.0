package crypto

// Honest Go-side crypto surface (batch 24).
//
// Removed: the old "QuantumVerify"/"QuantumSign" scheme, which was
// just a hash of public inputs (sha3-512(pubkey || message)) —
// anyone could forge a "signature" for any key/message, and
// QuantumSign output could never verify under it. There is NO
// post-quantum signature scheme in the Go sidecar; do not claim
// one. What exists:
//   - Ed25519 signatures (standard library), used by the Go
//     mempool's signature check. Not post-quantum.
//   - Kyber512 KEM (CIRCL) for key encapsulation. A KEM is not a
//     signature scheme.
// Rust-side Dilithium2 (hybrid tx v2, off by default) is separate
// and does not cover this sidecar.

import (
	"crypto/ed25519"
	"crypto/rand"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"golang.org/x/crypto/sha3"
)

// Ed25519Keypair is a plain Ed25519 signing keypair (not PQ).
type Ed25519Keypair struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

func GenerateEd25519Keypair() (*Ed25519Keypair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Ed25519Keypair{PublicKey: pub, PrivateKey: priv}, nil
}

// Ed25519Sign signs message with the private key.
func Ed25519Sign(privateKey ed25519.PrivateKey, message []byte) []byte {
	return ed25519.Sign(privateKey, message)
}

// Ed25519Verify verifies an Ed25519 signature. Fail-closed on
// malformed key/signature lengths and small-order points.
func Ed25519Verify(publicKey, message, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	// crypto/ed25519 alone follows permissive verification semantics.
	// Reject small-order public keys and R using the library's point
	// decoder/cofactor operation before the ordinary signature equation.
	if !nonSmallOrderEd25519Point(publicKey) || !nonSmallOrderEd25519Point(signature[:32]) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
}

// nonSmallOrderEd25519Point is a point-validity and small-order check,
// not a new signature implementation or full subgroup proof.
func nonSmallOrderEd25519Point(encoded []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(encoded)
	if err != nil {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}

// KyberKeypair is a Kyber512 KEM keypair (encapsulation only,
// not signatures).
type KyberKeypair struct {
	PublicKey  []byte
	PrivateKey []byte
}

// GenerateKyberKeypair - Kyber512 KEM keypair using CIRCL.
func GenerateKyberKeypair() (*KyberKeypair, error) {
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
	return &KyberKeypair{
		PublicKey:  pubBytes,
		PrivateKey: privBytes,
	}, nil
}

// KyberEncapsulate returns ciphertext + shared secret.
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

// KyberDecapsulate derives the shared secret from a ciphertext.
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

// LatticeEncryption is Kyber512 KEM + SHAKE256 stream XOR.
// NOTE: this is unauthenticated encryption (no AEAD tag) —
// ciphertexts are malleable. Do not use for value-bearing data
// without adding authenticated encryption.
type LatticeEncryption struct {
	scheme kem.Scheme
}

func NewLatticeEncryption() *LatticeEncryption {
	return &LatticeEncryption{
		scheme: kyber512.Scheme(),
	}
}

// Encrypt using Kyber KEM + SHAKE256 stream (ciphertext || sealed).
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

// Decrypt using Kyber KEM + SHAKE256 stream.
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
