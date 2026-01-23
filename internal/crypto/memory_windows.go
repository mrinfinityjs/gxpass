// +build windows

package crypto

// LockMemory is a no-op on Windows (mlock not available)
func LockMemory(data []byte) error {
	// Windows doesn't have mlock/munlock equivalent
	// VirtualLock exists but requires different approach
	// For now, return nil (no-op)
	return nil
}

// UnlockMemory is a no-op on Windows
func UnlockMemory(data []byte) error {
	return nil
}
