package gui

import (
	"fmt"
	"sync"
	"time"
	"fyne.io/fyne/v2/widget"
)

// DebugLog is a global debug logger that persists across tabs
type DebugLog struct {
	entries []string
	mutex   sync.RWMutex
	maxLines int
	textWidget *widget.Entry
}

var globalDebugLog *DebugLog
var debugLogOnce sync.Once

// GetDebugLog returns the global debug log instance
func GetDebugLog() *DebugLog {
	debugLogOnce.Do(func() {
		globalDebugLog = &DebugLog{
			entries:   make([]string, 0, 1000),
			maxLines:  1000,
			textWidget: nil,
		}
	})
	return globalDebugLog
}

// SetTextWidget sets the text widget to display debug messages
func (dl *DebugLog) SetTextWidget(widget *widget.Entry) {
	dl.mutex.Lock()
	defer dl.mutex.Unlock()
	dl.textWidget = widget
}

// Add adds a debug message to the log
func (dl *DebugLog) Add(message string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	entry := fmt.Sprintf("[%s] %s", timestamp, message)
	
	dl.mutex.Lock()
	defer dl.mutex.Unlock()
	
	dl.entries = append(dl.entries, entry)
	
	// Remove old entries if we exceed maxLines
	if len(dl.entries) > dl.maxLines {
		dl.entries = dl.entries[len(dl.entries)-dl.maxLines:]
	}
	
	// Update text widget if set
	if dl.textWidget != nil {
		dl.updateTextWidget()
	}
}

// AddError adds an error message to the log
func (dl *DebugLog) AddError(err error) {
	dl.Add(fmt.Sprintf("ERROR: %v", err))
}

// AddPeerDiscovery adds a peer discovery message
func (dl *DebugLog) AddPeerDiscovery(peerName, publicKey string) {
	// Show first 32 chars of public key for readability
	keyPreview := publicKey
	if len(publicKey) > 32 {
		keyPreview = publicKey[:32] + "..."
	}
	dl.Add(fmt.Sprintf("Peer discovered: %s (Public Key: %s)", peerName, keyPreview))
}

// AddLatencyUpdate adds a latency update message
func (dl *DebugLog) AddLatencyUpdate(peerName string, latency time.Duration) {
	dl.Add(fmt.Sprintf("Latency updated for %s: %v", peerName, latency))
}

// AddPeerCount adds a peer count update message
func (dl *DebugLog) AddPeerCount(deviceName string, count int) {
	dl.Add(fmt.Sprintf("Device %s now has %d peer(s)", deviceName, count))
}

// updateTextWidget updates the text widget with all entries
func (dl *DebugLog) updateTextWidget() {
	if dl.textWidget == nil {
		return
	}
	
	text := ""
	for _, entry := range dl.entries {
		text += entry + "\n"
	}
	
	dl.textWidget.SetText(text)
	// Scroll to bottom - set cursor to end
	dl.textWidget.CursorColumn = len(text)
	dl.textWidget.CursorRow = len(dl.entries)
}

// GetText returns all log entries as a single string
func (dl *DebugLog) GetText() string {
	dl.mutex.RLock()
	defer dl.mutex.RUnlock()
	
	text := ""
	for _, entry := range dl.entries {
		text += entry + "\n"
	}
	return text
}
