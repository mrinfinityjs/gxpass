package clipboard

import (
	"crypto/sha256"
	"time"
	
	"fyne.io/fyne/v2"
)

// CopyWithAutoErase copies text to clipboard and erases it after duration if hash matches
func CopyWithAutoErase(window fyne.Window, text string, expectedHash []byte, duration time.Duration) {
	if window == nil {
		return
	}
	
	// Get clipboard from window
	clipboard := window.Clipboard()
	if clipboard == nil {
		return
	}
	
	// Copy to clipboard
	clipboard.SetContent(text)
	
	// Start goroutine to erase after duration
	go func() {
		time.Sleep(duration)
		
		// Check if clipboard content matches
		currentContent := clipboard.Content()
		currentHash := sha256.Sum256([]byte(currentContent))
		
		// Compare hashes
		if hashMatches(currentHash[:], expectedHash) {
			// Clear clipboard
			clipboard.SetContent("")
		}
	}()
}

func hashMatches(hash1, hash2 []byte) bool {
	if len(hash1) != len(hash2) {
		return false
	}
	for i := range hash1 {
		if hash1[i] != hash2[i] {
			return false
		}
	}
	return true
}
