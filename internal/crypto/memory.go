// +build !windows

package crypto

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LockMemory locks a memory region to prevent it from being swapped to disk
// This helps protect sensitive data like keys and passwords from being written to swap
// Returns nil on success, or an error if locking fails (e.g., insufficient privileges)
// 
// Note: TPM (Trusted Platform Module) support is planned for future releases
// to provide hardware-backed key storage and additional security features.
func LockMemory(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	
	// Get pointer to the underlying memory
	ptr := unsafe.Pointer(&data[0])
	length := uintptr(len(data))
	
	// Call mlock to lock the memory
	_, _, errno := unix.Syscall(unix.SYS_MLOCK, uintptr(ptr), length, 0)
	if errno != 0 {
		return errno
	}
	
	// Prevent GC from moving the data while it's locked
	runtime.KeepAlive(data)
	
	return nil
}

// UnlockMemory unlocks a memory region previously locked with LockMemory
func UnlockMemory(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	
	// Get pointer to the underlying memory
	ptr := unsafe.Pointer(&data[0])
	length := uintptr(len(data))
	
	// Call munlock to unlock the memory
	_, _, errno := unix.Syscall(unix.SYS_MUNLOCK, uintptr(ptr), length, 0)
	if errno != 0 {
		return errno
	}
	
	return nil
}

// SecureBytes is a wrapper around []byte that automatically locks/unlocks memory
type SecureBytes struct {
	data []byte
	locked bool
}

// NewSecureBytes creates a new SecureBytes and locks the memory
func NewSecureBytes(data []byte) (*SecureBytes, error) {
	sb := &SecureBytes{
		data: make([]byte, len(data)),
		locked: false,
	}
	copy(sb.data, data)
	
	if err := LockMemory(sb.data); err != nil {
		return nil, err
	}
	
	sb.locked = true
	return sb, nil
}

// Bytes returns the underlying byte slice
func (sb *SecureBytes) Bytes() []byte {
	return sb.data
}

// Clear zeros out the memory and unlocks it
func (sb *SecureBytes) Clear() {
	if sb.locked {
		// Zero out the memory before unlocking
		for i := range sb.data {
			sb.data[i] = 0
		}
		UnlockMemory(sb.data)
		sb.locked = false
	}
	sb.data = nil
}

// Len returns the length of the data
func (sb *SecureBytes) Len() int {
	return len(sb.data)
}
