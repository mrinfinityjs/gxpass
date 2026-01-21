package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// PublicKey represents a public key for signing
type PublicKey struct {
	Key ed25519.PublicKey
}

// PrivateKey represents a private key for signing
type PrivateKey struct {
	Key ed25519.PrivateKey
}

// DerivePublicKey derives a public key from a private key
func DerivePublicKey(privateKey ed25519.PrivateKey) ed25519.PublicKey {
	// ed25519 private keys contain the public key
	return privateKey.Public().(ed25519.PublicKey)
}

// SignMessage signs a message with a private key
func SignMessage(message []byte, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}
	
	// Sign the message
	signature := ed25519.Sign(privateKey, message)
	return signature, nil
}

// VerifySignature verifies a signature against a message and public key
func VerifySignature(message []byte, signature []byte, publicKey ed25519.PublicKey) bool {
	if len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	
	return ed25519.Verify(publicKey, message, signature)
}

// EncodePublicKey encodes a public key to base64 string
func EncodePublicKey(publicKey ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(publicKey)
}

// DecodePublicKey decodes a public key from base64 string
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	
	if len(data) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key size")
	}
	
	return ed25519.PublicKey(data), nil
}

// HashMessage creates a SHA256 hash of a message
func HashMessage(message []byte) []byte {
	hash := sha256.Sum256(message)
	return hash[:]
}

// SignMessageHash signs a message hash with a private key
func SignMessageHash(messageHash []byte, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(messageHash) != sha256.Size {
		return nil, errors.New("invalid message hash size")
	}
	
	// Sign the hash
	signature := ed25519.Sign(privateKey, messageHash)
	return signature, nil
}

// VerifySignatureHash verifies a signature against a message hash and public key
func VerifySignatureHash(messageHash []byte, signature []byte, publicKey ed25519.PublicKey) bool {
	if len(messageHash) != sha256.Size {
		return false
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	
	return ed25519.Verify(publicKey, messageHash, signature)
}
