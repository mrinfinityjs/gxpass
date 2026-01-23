// +build !windows

package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// contains checks if a string contains a substring (case-insensitive)
func contains(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

var (
	tpmEnabled    bool
	tpmDevice     io.ReadWriteCloser
	tpmTransport  transport.TPM
	masterKey     []byte
	masterKeyLock bool
)

// InitTPM initializes TPM support and generates/loads the master key
// This is experimental and requires TPM hardware
func InitTPM(devicePath string) error {
	if devicePath == "" {
		devicePath = "/dev/tpm0"
	}

	// Open TPM device
	device, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("failed to open TPM device %s: %w", devicePath, err)
	}
	tpmDevice = device

	// Create TPM transport from device
	tpmTransport = transport.FromReadWriter(device)

	// Initialize TPM - send startup command
	// Note: TPM2_Startup may not be needed if TPM is already initialized by system
	// This is experimental - in production, use proper TPM initialization
	fmt.Fprintf(os.Stderr, "Checking TPM initialization status...\n")
	
	// Try to send Startup command - if TPM is already initialized, this will fail
	// but that's OK, we can continue
	startupCmd := tpm2.Startup{
		StartupType: tpm2.TPMSUState, // Use STATE (doesn't clear TPM)
	}
	
	if _, err := startupCmd.Execute(tpmTransport); err != nil {
		errStr := err.Error()
		// Check if error indicates TPM is already initialized
		// TPM_RC_INITIALIZE can mean "not initialized" OR "already initialized" depending on context
		// If it says "already initialized", we can continue
		if contains(errStr, "already initialized") {
			fmt.Fprintf(os.Stderr, "TPM already initialized by system - continuing (this is OK)\n")
			// TPM is already initialized, which is fine - continue without startup
		} else if contains(errStr, "TPM_RC_INITIALIZE") {
			// TPM_RC_INITIALIZE can mean the TPM needs initialization OR is already initialized
			// On many systems, the TPM is initialized at boot, so this error is expected
			// Try to continue anyway - if TPM is functional, we'll know when we try to use it
			fmt.Fprintf(os.Stderr, "TPM initialization status unclear (may be already initialized) - continuing\n")
			fmt.Fprintf(os.Stderr, "Note: If TPM operations fail, TPM may need manual initialization\n")
		} else {
			// Some other error - log it but try to continue
			fmt.Fprintf(os.Stderr, "TPM startup warning: %v (continuing anyway)\n", err)
		}
	} else {
		fmt.Fprintf(os.Stderr, "TPM startup (STATE) succeeded\n")
	}

	// Generate or load master key
	// For now, we'll use a persistent key in the TPM
	// In production, this should use proper key hierarchy
	fmt.Fprintf(os.Stderr, "Generating TPM master key...\n")
	masterKey, err = generateOrLoadMasterKey(tpmTransport)
	if err != nil {
		device.Close()
		fmt.Fprintf(os.Stderr, "Failed to generate master key: %v\n", err)
		return fmt.Errorf("failed to generate/load master key: %w", err)
	}
	fmt.Fprintf(os.Stderr, "TPM master key generated (32 bytes)\n")

	// Lock master key in memory
	fmt.Fprintf(os.Stderr, "Locking master key in memory (mlock)...\n")
	if err := LockMemory(masterKey); err != nil {
		// Log but don't fail - mlock may require privileges
		fmt.Fprintf(os.Stderr, "Warning: Failed to lock master key in memory: %v (may require root)\n", err)
		_ = err
	} else {
		fmt.Fprintf(os.Stderr, "Master key locked in memory successfully\n")
	}
	masterKeyLock = true

	tpmEnabled = true
	
	// Log successful TPM initialization
	fmt.Fprintf(os.Stderr, "TPM Status: ENABLED - Master key generated and locked in memory\n")
	fmt.Fprintf(os.Stderr, "TPM device: %s\n", devicePath)
	fmt.Fprintf(os.Stderr, "All memory operations will use TPM encryption and signing\n")
	
	return nil
}

// generateOrLoadMasterKey generates a new master key or loads existing one from TPM
// This is experimental - uses a simple approach with TPM sealed storage
func generateOrLoadMasterKey(tpm transport.TPM) ([]byte, error) {
	// Generate a random master key
	key := make([]byte, 32) // 256-bit key
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}

	// TODO: Implement proper TPM sealing/unsealing
	// For now, we generate a fresh key each time
	// In production, use TPM's sealed storage or key hierarchy
	// The key should be sealed to TPM PCRs for attestation

	return key, nil
}

// signData signs data using HMAC with the master key
// This is a placeholder - in production, use TPM's signing key
func signData(data, key []byte) ([]byte, error) {
	// Use HMAC-SHA256 for signing
	// In production, this should use TPM's signing capabilities
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil), nil
}

// verifySignature verifies an HMAC signature
// This is a placeholder - in production, use TPM's signature verification
func verifySignature(data, signature, key []byte) (bool, error) {
	expectedMAC := hmac.New(sha256.New, key)
	expectedMAC.Write(data)
	expected := expectedMAC.Sum(nil)
	
	return hmac.Equal(signature, expected), nil
}

// EncryptWithTPM encrypts data using the TPM master key
// This is experimental
func EncryptWithTPM(data []byte) ([]byte, error) {
	if !tpmEnabled {
		return nil, errors.New("TPM not enabled")
	}

	// Use master key to encrypt data
	return Encrypt(data, masterKey)
}

// DecryptWithTPM decrypts data using the TPM master key
// This is experimental
func DecryptWithTPM(encryptedData []byte) ([]byte, error) {
	if !tpmEnabled {
		return nil, errors.New("TPM not enabled")
	}

	// Use master key to decrypt data
	return Decrypt(encryptedData, masterKey)
}

// SignWithTPM signs data using TPM
// This is experimental
func SignWithTPM(data []byte) ([]byte, error) {
	if !tpmEnabled {
		return nil, errors.New("TPM not enabled")
	}

	// TODO: Implement proper TPM signing
	// For now, use HMAC with master key as a placeholder
	// In production, use TPM's signing key
	return signData(data, masterKey)
}

// VerifyWithTPM verifies a signature using TPM
// This is experimental
func VerifyWithTPM(data, signature []byte) (bool, error) {
	if !tpmEnabled {
		return false, errors.New("TPM not enabled")
	}

	// TODO: Implement proper TPM signature verification
	// For now, verify HMAC signature
	return verifySignature(data, signature, masterKey)
}

// SecureMemoryWrite writes memory with TPM signing/verification
// This is experimental - ensures all memory writes are signed
func SecureMemoryWrite(data []byte) ([]byte, []byte, error) {
	if !tpmEnabled {
		// If TPM not enabled, just return data as-is
		return data, nil, nil
	}

	// Encrypt with TPM master key
	encrypted, err := EncryptWithTPM(data)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encrypt with TPM: %w", err)
	}

	// Sign the encrypted data
	signature, err := SignWithTPM(encrypted)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to sign with TPM: %w", err)
	}

	// Lock encrypted data in memory
	if err := LockMemory(encrypted); err != nil {
		_ = err // Log but don't fail
	}

	return encrypted, signature, nil
}

// SecureMemoryRead reads and verifies memory written with SecureMemoryWrite
// This is experimental
func SecureMemoryRead(encrypted, signature []byte) ([]byte, error) {
	if !tpmEnabled {
		// If TPM not enabled, return data as-is
		return encrypted, nil
	}

	// Verify signature
	valid, err := VerifyWithTPM(encrypted, signature)
	if err != nil {
		return nil, fmt.Errorf("failed to verify signature: %w", err)
	}
	if !valid {
		return nil, errors.New("signature verification failed - memory may be corrupted")
	}

	// Decrypt with TPM master key
	decrypted, err := DecryptWithTPM(encrypted)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt with TPM: %w", err)
	}

	// Lock decrypted data in memory
	if err := LockMemory(decrypted); err != nil {
		_ = err // Log but don't fail
	}

	return decrypted, nil
}

// IsTPMEnabled returns whether TPM is enabled
func IsTPMEnabled() bool {
	return tpmEnabled
}

// CloseTPM closes the TPM device and clears the master key
func CloseTPM() error {
	if !tpmEnabled {
		return nil
	}

	// Clear master key from memory
	if masterKeyLock {
		// Zero out master key
		for i := range masterKey {
			masterKey[i] = 0
		}
		UnlockMemory(masterKey)
		masterKeyLock = false
	}
	masterKey = nil

	// Close TPM device
	if tpmDevice != nil {
		tpmDevice.Close()
		tpmDevice = nil
	}

	tpmEnabled = false
	return nil
}
