// +build windows

package crypto

import (
	"errors"
)

// InitTPM is a stub for Windows (TPM support not yet implemented)
func InitTPM(devicePath string) error {
	return errors.New("TPM support not yet implemented on Windows")
}

// EncryptWithTPM is a stub for Windows
func EncryptWithTPM(data []byte) ([]byte, error) {
	return nil, errors.New("TPM not available on Windows")
}

// DecryptWithTPM is a stub for Windows
func DecryptWithTPM(encryptedData []byte) ([]byte, error) {
	return nil, errors.New("TPM not available on Windows")
}

// SignWithTPM is a stub for Windows
func SignWithTPM(data []byte) ([]byte, error) {
	return nil, errors.New("TPM not available on Windows")
}

// VerifyWithTPM is a stub for Windows
func VerifyWithTPM(data, signature []byte) (bool, error) {
	return false, errors.New("TPM not available on Windows")
}

// SecureMemoryWrite is a stub for Windows
func SecureMemoryWrite(data []byte) ([]byte, []byte, error) {
	return nil, nil, errors.New("TPM not available on Windows")
}

// SecureMemoryRead is a stub for Windows
func SecureMemoryRead(encrypted, signature []byte) ([]byte, error) {
	return nil, errors.New("TPM not available on Windows")
}

// IsTPMEnabled returns false on Windows
func IsTPMEnabled() bool {
	return false
}

// CloseTPM is a stub for Windows
func CloseTPM() error {
	return nil
}
