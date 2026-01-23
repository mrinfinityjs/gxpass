package gui

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"fyne.io/fyne/v2/widget"
	"gxpass/internal/storage"
)

// DebugLog is a global debug logger that persists across tabs
type DebugLog struct {
	entries []string
	mutex   sync.RWMutex
	maxLines int
	textWidget *widget.Entry
	logFilePath string
}

var globalDebugLog *DebugLog
var debugLogOnce sync.Once

// GetDebugLog returns the global debug log instance
func GetDebugLog() *DebugLog {
	fmt.Fprintf(os.Stderr, "GetDebugLog: Starting...\n")
	debugLogOnce.Do(func() {
		fmt.Fprintf(os.Stderr, "GetDebugLog: Initializing (once)...\n")
		// Get debug log file path (~/.gxpass/debug.log)
		baseDir, err := storage.GetBaseDir()
		if err != nil {
			homeDir, _ := os.UserHomeDir()
			baseDir = filepath.Join(homeDir, ".gxpass")
		}
		logFilePath := filepath.Join(baseDir, "debug.log")
		fmt.Fprintf(os.Stderr, "GetDebugLog: Log file path: %s\n", logFilePath)
		
		globalDebugLog = &DebugLog{
			entries:   make([]string, 0, 1000),
			maxLines:  1000,
			textWidget: nil,
			logFilePath: logFilePath,
		}
		
		fmt.Fprintf(os.Stderr, "GetDebugLog: Loading from file...\n")
		// Load existing log file
		globalDebugLog.loadFromFile()
		fmt.Fprintf(os.Stderr, "GetDebugLog: Load from file complete\n")
	})
	fmt.Fprintf(os.Stderr, "GetDebugLog: Returning\n")
	return globalDebugLog
}

// loadFromFile loads debug log entries from file
func (dl *DebugLog) loadFromFile() {
	// Ensure directory exists
	dir := filepath.Dir(dl.logFilePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	
	file, err := os.Open(dl.logFilePath)
	if err != nil {
		// File doesn't exist yet, that's okay
		return
	}
	defer file.Close()
	
	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	
	if err := scanner.Err(); err != nil {
		return
	}
	
	// Keep only the last maxLines entries
	if len(lines) > dl.maxLines {
		lines = lines[len(lines)-dl.maxLines:]
	}
	
	dl.mutex.Lock()
	dl.entries = lines
	dl.mutex.Unlock()
}

// saveToFile saves debug log entries to file
func (dl *DebugLog) saveToFile() {
	// Ensure directory exists
	dir := filepath.Dir(dl.logFilePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	
	dl.mutex.RLock()
	entries := make([]string, len(dl.entries))
	copy(entries, dl.entries)
	dl.mutex.RUnlock()
	
	file, err := os.OpenFile(dl.logFilePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return
	}
	defer file.Close()
	
	writer := bufio.NewWriter(file)
	for _, entry := range entries {
		writer.WriteString(entry + "\n")
	}
	writer.Flush()
}

// SetTextWidget sets the text widget to display debug messages
func (dl *DebugLog) SetTextWidget(widget *widget.Entry) {
	fmt.Fprintf(os.Stderr, "SetTextWidget: Starting...\n")
	dl.mutex.Lock()
	dl.textWidget = widget
	dl.mutex.Unlock()
	
	fmt.Fprintf(os.Stderr, "SetTextWidget: Updating widget...\n")
	// Update widget with existing entries
	dl.updateTextWidget()
	fmt.Fprintf(os.Stderr, "SetTextWidget: Complete\n")
}

// Add adds a debug message to the log
func (dl *DebugLog) Add(message string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	entry := fmt.Sprintf("[%s] %s", timestamp, message)
	
	dl.mutex.Lock()
	dl.entries = append(dl.entries, entry)
	
	// Remove old entries if we exceed maxLines
	if len(dl.entries) > dl.maxLines {
		dl.entries = dl.entries[len(dl.entries)-dl.maxLines:]
	}
	dl.mutex.Unlock()
	
	// Save to file (async, don't block)
	go dl.saveToFile()
	
	// Update text widget if set (must be done outside mutex to avoid deadlock)
	// Use a goroutine to avoid blocking if widget update is slow
	if dl.textWidget != nil {
		go func() {
			dl.updateTextWidget()
		}()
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
	
	dl.mutex.RLock()
	entries := make([]string, len(dl.entries))
	copy(entries, dl.entries)
	dl.mutex.RUnlock()
	
	text := ""
	for _, entry := range entries {
		text += entry + "\n"
	}
	
	dl.textWidget.SetText(text)
	// Note: Scrolling to bottom is handled by the scroll container in main_window.go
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
