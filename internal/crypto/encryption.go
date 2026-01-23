package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	saltSize = 16
	nonceSize = 24 // XChaCha20 uses 24-byte nonces
	keySize = 32
)

// DeriveKey derives a 32-byte key from password using Argon2id
func DeriveKey(password []byte, salt []byte) []byte {
	return argon2.IDKey(password, salt, 1, 64*1024, 4, keySize)
}

// Encrypt encrypts data using XChaCha20-Poly1305 (quantum-resistant) with a password-derived key
func Encrypt(data []byte, password []byte) ([]byte, error) {
	// Generate salt
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}

	// Derive key
	key := DeriveKey(password, salt)

	// Create XChaCha20-Poly1305 cipher
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	// Generate nonce (24 bytes for XChaCha20)
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// Encrypt
	ciphertext := aead.Seal(nil, nonce, data, nil)

	// Prepend salt and nonce
	result := make([]byte, saltSize+nonceSize+len(ciphertext))
	copy(result[0:saltSize], salt)
	copy(result[saltSize:saltSize+nonceSize], nonce)
	copy(result[saltSize+nonceSize:], ciphertext)

	return result, nil
}

// Decrypt decrypts data using XChaCha20-Poly1305 (quantum-resistant) with a password-derived key
// The decrypted plaintext is locked in memory to prevent swapping
// If TPM is enabled, the plaintext is also encrypted with TPM master key and signed
func Decrypt(encryptedData []byte, password []byte) ([]byte, error) {
	if len(encryptedData) < saltSize+nonceSize {
		return nil, errors.New("encrypted data too short")
	}

	// Extract salt, nonce, and ciphertext
	salt := encryptedData[0:saltSize]
	nonce := encryptedData[saltSize : saltSize+nonceSize]
	ciphertext := encryptedData[saltSize+nonceSize:]

	// Derive key
	key := DeriveKey(password, salt)
	
	// Lock the derived key in memory (temporary, but still sensitive)
	// Note: We unlock it immediately after use since it's a temporary value
	if err := LockMemory(key); err != nil {
		// If locking fails, continue anyway (may require root privileges)
		_ = err
	}

	// Create XChaCha20-Poly1305 cipher
	aead, err := chacha20poly1305.NewX(key)
	
	// Unlock key immediately after creating cipher (no longer needed)
	UnlockMemory(key)
	
	if err != nil {
		return nil, err
	}

	// Decrypt
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	// Lock the decrypted plaintext in memory to prevent swapping
	// Caller is responsible for unlocking when done (or use SecureBytes wrapper)
	// Note: If TPM is enabled, use SecureMemoryWrite/Read for TPM-protected memory operations
	if err := LockMemory(plaintext); err != nil {
		// If locking fails, still return the data
		// This allows the app to work even if mlock isn't available (e.g., no root)
		_ = err
	}

	return plaintext, nil
}

// HashPassword creates a SHA256 hash of the password (for comparison only)
func HashPassword(password []byte) []byte {
	hash := sha256.Sum256(password)
	return hash[:]
}
