package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
)

// GenerateEd25519Key generates a new ed25519 key pair
func GenerateEd25519Key() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	return privateKey, publicKey, err
}

// EncodePrivateKey encodes a private key to PEM format
func EncodePrivateKey(key ed25519.PrivateKey) []byte {
	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: key,
	}
	return pem.EncodeToMemory(block)
}

// DecodePrivateKey decodes a private key from PEM format
func DecodePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, errors.New("invalid PEM block type")
	}
	return ed25519.PrivateKey(block.Bytes), nil
}

// EncryptPrivateKey encrypts a private key with a password
func EncryptPrivateKey(key ed25519.PrivateKey, password []byte) ([]byte, error) {
	keyData := EncodePrivateKey(key)
	return Encrypt(keyData, password)
}

// DecryptPrivateKey decrypts a private key with a password
// The decrypted key data is locked in memory to prevent swapping
// Note: The returned private key's underlying memory is locked.
// To unlock, you can use UnlockMemory on the key's byte slice, but be careful
// as ed25519.PrivateKey is a []byte alias and modifying it may cause issues.
func DecryptPrivateKey(encryptedKey []byte, password []byte) (ed25519.PrivateKey, error) {
	keyData, err := Decrypt(encryptedKey, password)
	if err != nil {
		return nil, err
	}
	
	// Decode the key (this creates a new slice)
	privateKey, err := DecodePrivateKey(keyData)
	if err != nil {
		// Unlock keyData before returning error
		UnlockMemory(keyData)
		return nil, err
	}
	
	// Lock the decoded private key's memory
	// Note: ed25519.PrivateKey is []byte, so we can lock it directly
	if err := LockMemory(privateKey); err != nil {
		// If locking fails, still return the key
		// This allows the app to work even if mlock isn't available (e.g., no root)
		_ = err
	}
	
	// Unlock the intermediate keyData (we have the decoded key now)
	UnlockMemory(keyData)
	
	return privateKey, nil
}
