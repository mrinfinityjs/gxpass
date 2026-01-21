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
func DecryptPrivateKey(encryptedKey []byte, password []byte) (ed25519.PrivateKey, error) {
	keyData, err := Decrypt(encryptedKey, password)
	if err != nil {
		return nil, err
	}
	return DecodePrivateKey(keyData)
}
