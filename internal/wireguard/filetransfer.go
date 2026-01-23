package wireguard

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	cryptolib "gxpass/internal/crypto"
	"gxpass/internal/storage"
)

// FileTransferRequest represents a request to transfer a file or directory
type FileTransferRequest struct {
	Type         string        `json:"type"` // "file" or "directory"
	Filename     string        `json:"filename"`
	Size         int64         `json:"size"`
	SenderName   string        `json:"sender_name"`   // Key file name
	SenderKey    string        `json:"sender_key"`    // Base64 encoded public key
	WireguardIP  string        `json:"wireguard_ip"`  // Sender's WireGuard IP
	Latency      time.Duration `json:"latency"`
	Timestamp    int64         `json:"timestamp"`
}

// FileTransferResponse represents a response to a file transfer request
type FileTransferResponse struct {
	Accepted bool   `json:"accepted"`
	Message  string `json:"message,omitempty"`
}

// FileTransferProgress represents progress information for a file transfer
type FileTransferProgress struct {
	BytesSent     int64         `json:"bytes_sent"`
	TotalBytes    int64         `json:"total_bytes"`
	Bandwidth     float64       `json:"bandwidth"` // bytes per second
	Latency       time.Duration `json:"latency"`
	Error         string        `json:"error,omitempty"`
	Completed     bool          `json:"completed"`
}

// FileTransferCallback is a function type for handling file transfer requests
type FileTransferCallback func(peerID peer.ID, request FileTransferRequest) (bool, error)

// FileTransferProgressCallback is a function type for reporting transfer progress
type FileTransferProgressCallback func(peerID peer.ID, progress FileTransferProgress)

var (
	fileTransferCallbacks      = make(map[peer.ID]FileTransferCallback)
	fileTransferProgressCallbacks = make(map[peer.ID]FileTransferProgressCallback)
	fileTransferCallbacksMutex  sync.RWMutex
)

// SetFileTransferCallback sets a callback for handling file transfer requests
func (wd *WireguardDevice) SetFileTransferCallback(callback FileTransferCallback) {
	fileTransferCallbacksMutex.Lock()
	defer fileTransferCallbacksMutex.Unlock()
	fileTransferCallbacks[wd.Host.ID()] = callback
}

// SetFileTransferProgressCallback sets a callback for reporting transfer progress
func (wd *WireguardDevice) SetFileTransferProgressCallback(callback FileTransferProgressCallback) {
	fileTransferCallbacksMutex.Lock()
	defer fileTransferCallbacksMutex.Unlock()
	fileTransferProgressCallbacks[wd.Host.ID()] = callback
}

// extractLocalWireguardIP extracts the local WireGuard IP from the config
func extractLocalWireguardIP(config string) string {
	lines := strings.Split(config, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Address") {
			parts := strings.Split(line, "=")
			if len(parts) > 1 {
				ipList := strings.TrimSpace(parts[1])
				// Extract first IP (before comma if multiple)
				if idx := strings.Index(ipList, ","); idx > 0 {
					ipList = ipList[:idx]
				}
				// Extract IP before / if CIDR notation
				if idx := strings.Index(ipList, "/"); idx > 0 {
					return strings.TrimSpace(ipList[:idx])
				}
				return strings.TrimSpace(ipList)
			}
		}
	}
	return ""
}

// handleFileTransferRequest handles incoming file transfer requests
func (wd *WireguardDevice) handleFileTransferRequest(s network.Stream) {
	defer s.Close()

	// Decode request
	decoder := json.NewDecoder(s)
	var request FileTransferRequest
	if err := decoder.Decode(&request); err != nil {
		return
	}

	// Verify sender's public key signature (request should be signed)
	// For now, we'll trust the peer ID matches
	peerID := s.Conn().RemotePeer()

	// Get callback for this device
	fileTransferCallbacksMutex.RLock()
	callback, exists := fileTransferCallbacks[wd.Host.ID()]
	fileTransferCallbacksMutex.RUnlock()

	if !exists {
		// No callback set, reject
		response := FileTransferResponse{
			Accepted: false,
			Message:  "No handler available",
		}
		encoder := json.NewEncoder(s)
		encoder.Encode(response)
		return
	}

	// Call callback to get user decision
	accepted, err := callback(peerID, request)
	if err != nil {
		response := FileTransferResponse{
			Accepted: false,
			Message:  err.Error(),
		}
		encoder := json.NewEncoder(s)
		encoder.Encode(response)
		return
	}

	// Send response
	response := FileTransferResponse{
		Accepted: accepted,
	}
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(response); err != nil {
		return
	}

	if !accepted {
		return
	}

	// Handle file transfer based on type
	if request.Type == "file" {
		wd.receiveFile(s, peerID, request)
	} else if request.Type == "directory" {
		wd.receiveDirectory(s, peerID, request)
	} else if request.Type == "pass" {
		wd.receivePass(s, peerID, request)
	} else if request.Type == "2fa" {
		wd.receive2FA(s, peerID, request)
	}
}

// receiveFile receives a file from a peer
func (wd *WireguardDevice) receiveFile(s network.Stream, peerID peer.ID, request FileTransferRequest) {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return
	}

	// Read file data
	fileData := make([]byte, request.Size)
	totalRead := int64(0)
	startTime := time.Now()

	for totalRead < request.Size {
		n, err := s.Read(fileData[totalRead:])
		if err != nil && err != io.EOF {
			// Report error
			fileTransferCallbacksMutex.RLock()
			progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
			fileTransferCallbacksMutex.RUnlock()
			if exists {
				progressCallback(peerID, FileTransferProgress{
					Error: err.Error(),
				})
			}
			return
		}
		if n == 0 {
			break
		}
		totalRead += int64(n)

		// Report progress
		fileTransferCallbacksMutex.RLock()
		progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
		fileTransferCallbacksMutex.RUnlock()
		if exists {
			elapsed := time.Since(startTime)
			bandwidth := float64(totalRead) / elapsed.Seconds()
			progressCallback(peerID, FileTransferProgress{
				BytesSent:  totalRead,
				TotalBytes: request.Size,
				Bandwidth:  bandwidth,
				Latency:    peerInfo.Latency,
			})
		}
	}

	// File data is already decrypted by sender, store as-is
	finalData := fileData[:totalRead]

	// Store file
	if err := storage.StoreP2PFile(peerInfo.Name, request.Filename, finalData); err != nil {
		fileTransferCallbacksMutex.RLock()
		progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
		fileTransferCallbacksMutex.RUnlock()
		if exists {
			progressCallback(peerID, FileTransferProgress{
				Error: err.Error(),
			})
		}
		return
	}

	// Report completion
	fileTransferCallbacksMutex.RLock()
	progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
	fileTransferCallbacksMutex.RUnlock()
	if exists {
		progressCallback(peerID, FileTransferProgress{
			BytesSent:  totalRead,
			TotalBytes: request.Size,
			Completed:  true,
		})
	}
}

// receiveDirectory receives a directory (zip file) from a peer
func (wd *WireguardDevice) receiveDirectory(s network.Stream, peerID peer.ID, request FileTransferRequest) {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return
	}

	// Read zip data
	zipData := make([]byte, request.Size)
	totalRead := int64(0)
	startTime := time.Now()

	for totalRead < request.Size {
		n, err := s.Read(zipData[totalRead:])
		if err != nil && err != io.EOF {
			fileTransferCallbacksMutex.RLock()
			progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
			fileTransferCallbacksMutex.RUnlock()
			if exists {
				progressCallback(peerID, FileTransferProgress{
					Error: err.Error(),
				})
			}
			return
		}
		if n == 0 {
			break
		}
		totalRead += int64(n)

		// Report progress
		fileTransferCallbacksMutex.RLock()
		progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
		fileTransferCallbacksMutex.RUnlock()
		if exists {
			elapsed := time.Since(startTime)
			bandwidth := float64(totalRead) / elapsed.Seconds()
			progressCallback(peerID, FileTransferProgress{
				BytesSent:  totalRead,
				TotalBytes: request.Size,
				Bandwidth:  bandwidth,
				Latency:    peerInfo.Latency,
			})
		}
	}

	// Store and extract directory
	dirName := strings.TrimSuffix(request.Filename, ".zip")
	if err := storage.StoreP2PDirectory(peerInfo.Name, dirName, zipData[:totalRead]); err != nil {
		fileTransferCallbacksMutex.RLock()
		progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
		fileTransferCallbacksMutex.RUnlock()
		if exists {
			progressCallback(peerID, FileTransferProgress{
				Error: err.Error(),
			})
		}
		return
	}

	// Report completion
	fileTransferCallbacksMutex.RLock()
	progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
	fileTransferCallbacksMutex.RUnlock()
	if exists {
		progressCallback(peerID, FileTransferProgress{
			BytesSent:  totalRead,
			TotalBytes: request.Size,
			Completed:  true,
		})
	}
}

// receivePass receives a password entry from a peer
func (wd *WireguardDevice) receivePass(s network.Stream, peerID peer.ID, request FileTransferRequest) {
	// Similar to receiveFile but for password entries
	wd.receiveFile(s, peerID, request)
}

// receive2FA receives a 2FA entry from a peer
func (wd *WireguardDevice) receive2FA(s network.Stream, peerID peer.ID, request FileTransferRequest) {
	// Similar to receiveFile but for 2FA entries
	wd.receiveFile(s, peerID, request)
}

// SendFile sends a file to a peer
func (wd *WireguardDevice) SendFile(peerID peer.ID, filePath string, keyPassword []byte) error {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return fmt.Errorf("peer not found")
	}

	// Read file
	fileData, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	// Decrypt if encrypted
	var finalData []byte
	if strings.HasSuffix(filePath, ".gxp") {
		decrypted, err := cryptolib.Decrypt(fileData, keyPassword)
		if err != nil {
			return fmt.Errorf("failed to decrypt file: %w", err)
		}
		finalData = decrypted
	} else {
		finalData = fileData
	}

	// Create request
	request := FileTransferRequest{
		Type:        "file",
		Filename:    filepath.Base(filePath),
		Size:        int64(len(finalData)),
		SenderName:  wd.IdentityName,
		SenderKey:   cryptolib.EncodePublicKey(wd.PublicKey),
		WireguardIP: extractLocalWireguardIP(wd.Config),
		Latency:     peerInfo.Latency,
		Timestamp:   time.Now().Unix(),
	}

	// Open stream
	ctx, cancel := context.WithTimeout(wd.ctx, 30*time.Second)
	defer cancel()

	s, err := wd.Host.NewStream(ctx, peerID, protocol.ID("/gxpass/filetransfer/1.0.0"))
	if err != nil {
		return err
	}
	defer s.Close()

	// Send request
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(request); err != nil {
		return err
	}

	// Read response
	var response FileTransferResponse
	decoder := json.NewDecoder(s)
	if err := decoder.Decode(&response); err != nil {
		return err
	}

	if !response.Accepted {
		return fmt.Errorf("transfer rejected: %s", response.Message)
	}

	// Send file data with progress reporting
	startTime := time.Now()
	totalSent := int64(0)
	chunkSize := int64(64 * 1024) // 64KB chunks

	for totalSent < int64(len(finalData)) {
		chunk := finalData[totalSent:]
		if int64(len(chunk)) > chunkSize {
			chunk = chunk[:chunkSize]
		}

		n, err := s.Write(chunk)
		if err != nil {
			return err
		}

		totalSent += int64(n)

		// Report progress
		fileTransferCallbacksMutex.RLock()
		progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
		fileTransferCallbacksMutex.RUnlock()
		if exists {
			elapsed := time.Since(startTime)
			bandwidth := float64(totalSent) / elapsed.Seconds()
			progressCallback(peerID, FileTransferProgress{
				BytesSent:  totalSent,
				TotalBytes: int64(len(finalData)),
				Bandwidth:  bandwidth,
				Latency:    peerInfo.Latency,
			})
		}
	}

	// Report completion
	fileTransferCallbacksMutex.RLock()
	progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
	fileTransferCallbacksMutex.RUnlock()
	if exists {
		progressCallback(peerID, FileTransferProgress{
			BytesSent:  totalSent,
			TotalBytes: int64(len(finalData)),
			Completed:  true,
		})
	}

	return nil
}

// SendDirectory sends a directory to a peer
func (wd *WireguardDevice) SendDirectory(peerID peer.ID, dirPath string) error {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return fmt.Errorf("peer not found")
	}

	// Create zip file in memory
	var zipData bytes.Buffer
	zipWriter := zip.NewWriter(&zipData)

	// Add files to zip
	err := filepath.Walk(dirPath, func(filePath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Get relative path
		relPath, err := filepath.Rel(dirPath, filePath)
		if err != nil {
			return err
		}

		relPath = filepath.ToSlash(relPath)

		if info.IsDir() {
			if relPath != "." {
				relPath += "/"
				_, err := zipWriter.Create(relPath)
				return err
			}
			return nil
		}

		zipEntry, err := zipWriter.Create(relPath)
		if err != nil {
			return err
		}

		fileData, err := os.ReadFile(filePath)
		if err != nil {
			return err
		}

		_, err = zipEntry.Write(fileData)
		return err
	})

	if err != nil {
		zipWriter.Close()
		return err
	}

	if err := zipWriter.Close(); err != nil {
		return err
	}

	zipBytes := zipData.Bytes()

	// Create request
	request := FileTransferRequest{
		Type:        "directory",
		Filename:    filepath.Base(dirPath) + ".zip",
		Size:        int64(len(zipBytes)),
		SenderName:  wd.IdentityName,
		SenderKey:   cryptolib.EncodePublicKey(wd.PublicKey),
		WireguardIP: extractLocalWireguardIP(wd.Config),
		Latency:     peerInfo.Latency,
		Timestamp:   time.Now().Unix(),
	}

	// Open stream
	ctx, cancel := context.WithTimeout(wd.ctx, 60*time.Second)
	defer cancel()

	s, err := wd.Host.NewStream(ctx, peerID, protocol.ID("/gxpass/filetransfer/1.0.0"))
	if err != nil {
		return err
	}
	defer s.Close()

	// Send request
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(request); err != nil {
		return err
	}

	// Read response
	var response FileTransferResponse
	decoder := json.NewDecoder(s)
	if err := decoder.Decode(&response); err != nil {
		return err
	}

	if !response.Accepted {
		return fmt.Errorf("transfer rejected: %s", response.Message)
	}

	// Send zip data with progress reporting
	startTime := time.Now()
	totalSent := int64(0)
	chunkSize := int64(64 * 1024) // 64KB chunks

	for totalSent < int64(len(zipBytes)) {
		chunk := zipBytes[totalSent:]
		if int64(len(chunk)) > chunkSize {
			chunk = chunk[:chunkSize]
		}

		n, err := s.Write(chunk)
		if err != nil {
			return err
		}

		totalSent += int64(n)

		// Report progress
		fileTransferCallbacksMutex.RLock()
		progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
		fileTransferCallbacksMutex.RUnlock()
		if exists {
			elapsed := time.Since(startTime)
			bandwidth := float64(totalSent) / elapsed.Seconds()
			progressCallback(peerID, FileTransferProgress{
				BytesSent:  totalSent,
				TotalBytes: int64(len(zipBytes)),
				Bandwidth:  bandwidth,
				Latency:    peerInfo.Latency,
			})
		}
	}

	// Report completion
	fileTransferCallbacksMutex.RLock()
	progressCallback, exists := fileTransferProgressCallbacks[wd.Host.ID()]
	fileTransferCallbacksMutex.RUnlock()
	if exists {
		progressCallback(peerID, FileTransferProgress{
			BytesSent:  totalSent,
			TotalBytes: int64(len(zipBytes)),
			Completed:  true,
		})
	}

	return nil
}

// SendPass sends a password entry to a peer
func (wd *WireguardDevice) SendPass(peerID peer.ID, passwordName string, keyPassword []byte) error {
	// Load password entry
	passwordsDir, err := storage.GetPasswordsDir()
	if err != nil {
		return err
	}

	filename := storage.SanitizeFilename(passwordName) + ".gxp"
	filePath := filepath.Join(passwordsDir, filename)

	return wd.SendFile(peerID, filePath, keyPassword)
}

// Send2FA sends a 2FA entry to a peer
func (wd *WireguardDevice) Send2FA(peerID peer.ID, twoFAName string, keyPassword []byte) error {
	// Load 2FA entry
	twoFADir, err := storage.Get2FADir()
	if err != nil {
		return err
	}

	filename := storage.SanitizeFilename(twoFAName) + ".gxp"
	filePath := filepath.Join(twoFADir, filename)

	return wd.SendFile(peerID, filePath, keyPassword)
}

// TwoFASyncRequest represents a request to sync 2FA entries
type TwoFASyncRequest struct {
	SenderName   string `json:"sender_name"`
	SenderKey    string `json:"sender_key"`
	WireguardIP  string `json:"wireguard_ip"`
	Latency      time.Duration `json:"latency"`
	Timestamp    int64  `json:"timestamp"`
}

// TwoFASyncResponse represents a response to a 2FA sync request
type TwoFASyncResponse struct {
	Accepted bool   `json:"accepted"`
	Message  string `json:"message,omitempty"`
}

// TwoFAEntryUpdate represents an update to a 2FA entry
type TwoFAEntryUpdate struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
	Issuer string `json:"issuer,omitempty"`
	Action string `json:"action"` // "add", "update", "delete"
}

// TwoFASyncCallback is a function type for handling 2FA sync requests
type TwoFASyncCallback func(peerID peer.ID, request TwoFASyncRequest) (bool, error)

// TwoFASyncUpdateCallback is a function type for reporting 2FA sync updates
type TwoFASyncUpdateCallback func(peerID peer.ID, entry TwoFAEntryUpdate)

var (
	twoFASyncCallbacks      = make(map[peer.ID]TwoFASyncCallback)
	twoFASyncUpdateCallbacks = make(map[peer.ID]TwoFASyncUpdateCallback)
	twoFASyncCallbacksMutex  sync.RWMutex
	syncedPeers             = make(map[peer.ID]bool) // Track which peers we're synced with (all 2FAs)
	syncedPeersMutex        sync.RWMutex
	synced2FAEntries         = make(map[string]map[string]bool) // Track specific 2FA entries synced: peerID -> entryName -> synced
	synced2FAEntriesMutex    sync.RWMutex
	syncFailureCounts        = make(map[string]map[string]int) // Track sync failures: peerID -> entryName -> failure count
	syncFailureCountsMutex   sync.RWMutex
)

// SetTwoFASyncCallback sets a callback for handling 2FA sync requests
func (wd *WireguardDevice) SetTwoFASyncCallback(callback TwoFASyncCallback) {
	twoFASyncCallbacksMutex.Lock()
	defer twoFASyncCallbacksMutex.Unlock()
	twoFASyncCallbacks[wd.Host.ID()] = callback
}

// SetTwoFASyncUpdateCallback sets a callback for reporting 2FA sync updates
func (wd *WireguardDevice) SetTwoFASyncUpdateCallback(callback TwoFASyncUpdateCallback) {
	twoFASyncCallbacksMutex.Lock()
	defer twoFASyncCallbacksMutex.Unlock()
	twoFASyncUpdateCallbacks[wd.Host.ID()] = callback
}

// IsSyncedWithPeer checks if we're synced with a peer (all 2FAs)
func (wd *WireguardDevice) IsSyncedWithPeer(peerID peer.ID) bool {
	syncedPeersMutex.RLock()
	defer syncedPeersMutex.RUnlock()
	return syncedPeers[peerID]
}

// SetSyncedWithPeer sets the sync state with a peer (all 2FAs)
func (wd *WireguardDevice) SetSyncedWithPeer(peerID peer.ID, synced bool) {
	syncedPeersMutex.Lock()
	defer syncedPeersMutex.Unlock()
	syncedPeers[peerID] = synced
}

// Is2FAEntrySynced checks if a specific 2FA entry is synced with a peer
func (wd *WireguardDevice) Is2FAEntrySynced(peerID peer.ID, entryName string) bool {
	synced2FAEntriesMutex.RLock()
	defer synced2FAEntriesMutex.RUnlock()
	
	peerKey := peerID.String()
	if entries, exists := synced2FAEntries[peerKey]; exists {
		return entries[entryName]
	}
	return false
}

// Set2FAEntrySynced sets the sync state for a specific 2FA entry
func (wd *WireguardDevice) Set2FAEntrySynced(peerID peer.ID, entryName string, synced bool) {
	synced2FAEntriesMutex.Lock()
	defer synced2FAEntriesMutex.Unlock()
	
	peerKey := peerID.String()
	if synced2FAEntries[peerKey] == nil {
		synced2FAEntries[peerKey] = make(map[string]bool)
	}
	synced2FAEntries[peerKey][entryName] = synced
	
	// If unsyncing, reset failure count
	if !synced {
		syncFailureCountsMutex.Lock()
		if syncFailureCounts[peerKey] != nil {
			delete(syncFailureCounts[peerKey], entryName)
		}
		syncFailureCountsMutex.Unlock()
	}
}

// RecordSyncFailure records a sync failure and auto-unsyncs after 3 failures
func (wd *WireguardDevice) RecordSyncFailure(peerID peer.ID, entryName string) bool {
	syncFailureCountsMutex.Lock()
	defer syncFailureCountsMutex.Unlock()
	
	peerKey := peerID.String()
	if syncFailureCounts[peerKey] == nil {
		syncFailureCounts[peerKey] = make(map[string]int)
	}
	
	syncFailureCounts[peerKey][entryName]++
	failureCount := syncFailureCounts[peerKey][entryName]
	
	// Auto-unsync after 3 failures
	if failureCount >= 3 {
		// Unsync this entry
		wd.Set2FAEntrySynced(peerID, entryName, false)
		
		// Check if all entries are unsynced, then unsync peer entirely
		synced2FAEntriesMutex.RLock()
		hasSyncedEntries := false
		if entries, exists := synced2FAEntries[peerKey]; exists {
			for _, synced := range entries {
				if synced {
					hasSyncedEntries = true
					break
				}
			}
		}
		synced2FAEntriesMutex.RUnlock()
		
		if !hasSyncedEntries {
			wd.SetSyncedWithPeer(peerID, false)
		}
		
		return true // Indicates auto-unsync occurred
	}
	
	return false
}

// GetSynced2FAEntries returns all synced 2FA entry names for a peer
func (wd *WireguardDevice) GetSynced2FAEntries(peerID peer.ID) []string {
	synced2FAEntriesMutex.RLock()
	defer synced2FAEntriesMutex.RUnlock()
	
	peerKey := peerID.String()
	if entries, exists := synced2FAEntries[peerKey]; exists {
		var result []string
		for entryName, synced := range entries {
			if synced {
				result = append(result, entryName)
			}
		}
		return result
	}
	return nil
}

// handleTwoFASyncRequest handles incoming 2FA sync requests
func (wd *WireguardDevice) handleTwoFASyncRequest(s network.Stream) {
	defer s.Close()

	// Decode request
	decoder := json.NewDecoder(s)
	var request TwoFASyncRequest
	if err := decoder.Decode(&request); err != nil {
		return
	}

	peerID := s.Conn().RemotePeer()

	// Get callback for this device
	twoFASyncCallbacksMutex.RLock()
	callback, exists := twoFASyncCallbacks[wd.Host.ID()]
	twoFASyncCallbacksMutex.RUnlock()

	if !exists {
		// No callback set, reject
		response := TwoFASyncResponse{
			Accepted: false,
			Message:  "No handler available",
		}
		encoder := json.NewEncoder(s)
		encoder.Encode(response)
		return
	}

	// Call callback to get user decision
	accepted, err := callback(peerID, request)
	if err != nil {
		response := TwoFASyncResponse{
			Accepted: false,
			Message:  err.Error(),
		}
		encoder := json.NewEncoder(s)
		encoder.Encode(response)
		return
	}

	// Send response
	response := TwoFASyncResponse{
		Accepted: accepted,
	}
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(response); err != nil {
		return
	}

	if !accepted {
		return
	}

	// Mark as synced
	wd.SetSyncedWithPeer(peerID, true)

	// Start receiving 2FA entries
	wd.receiveSynced2FAEntries(s, peerID)
}

// receiveSynced2FAEntries receives all 2FA entries from a peer
func (wd *WireguardDevice) receiveSynced2FAEntries(s network.Stream, peerID peer.ID) {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return
	}

	// Read entries until stream closes
	decoder := json.NewDecoder(s)
	for {
		var entry TwoFAEntryUpdate
		if err := decoder.Decode(&entry); err != nil {
			if err == io.EOF {
				break
			}
			continue
		}

		// Handle unsync action
		if entry.Action == "unsync" {
			// Unsync this entry
			wd.Unsync2FAEntry(peerID, entry.Name)
			
			// Remove from storage
			syncedDir, err := storage.GetP2PSynced2FADir(peerInfo.Name)
			if err == nil {
				filename := storage.SanitizeFilename(entry.Name) + ".json"
				filePath := filepath.Join(syncedDir, filename)
				os.Remove(filePath)
			}
			
			// Report unsync
			twoFASyncCallbacksMutex.RLock()
			updateCallback, exists := twoFASyncUpdateCallbacks[wd.Host.ID()]
			twoFASyncCallbacksMutex.RUnlock()
			if exists {
				updateCallback(peerID, TwoFAEntryUpdate{
					Action: "unsync",
					Name:   entry.Name,
				})
			}
			continue
		}

		// Store synced 2FA entry
		twoFAEntry := &storage.TwoFAEntry{
			Name:   entry.Name,
			Secret: entry.Secret,
			Issuer: entry.Issuer,
		}

		if entry.Action == "delete" {
			// Handle deletion (remove from storage)
			// For now, we'll just skip deleted entries
			continue
		}

		if err := storage.StoreSynced2FA(peerInfo.Name, twoFAEntry); err != nil {
			// Report error
			twoFASyncCallbacksMutex.RLock()
			updateCallback, exists := twoFASyncUpdateCallbacks[wd.Host.ID()]
			twoFASyncCallbacksMutex.RUnlock()
			if exists {
				updateCallback(peerID, TwoFAEntryUpdate{
					Action: "error",
					Name:   entry.Name,
				})
			}
			continue
		}

		// Report update
		twoFASyncCallbacksMutex.RLock()
		updateCallback, exists := twoFASyncUpdateCallbacks[wd.Host.ID()]
		twoFASyncCallbacksMutex.RUnlock()
		if exists {
			updateCallback(peerID, entry)
		}
	}
}

// SendSelected2FAEntries sends selected 2FA entries to a peer for syncing
func (wd *WireguardDevice) SendSelected2FAEntries(peerID peer.ID, entryNames []string, keyPassword []byte) error {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return fmt.Errorf("peer not found")
	}

	// Create sync request
	request := TwoFASyncRequest{
		SenderName:   wd.IdentityName,
		SenderKey:    cryptolib.EncodePublicKey(wd.PublicKey),
		WireguardIP:  extractLocalWireguardIP(wd.Config),
		Latency:      peerInfo.Latency,
		Timestamp:    time.Now().Unix(),
	}

	// Open stream
	ctx, cancel := context.WithTimeout(wd.ctx, 60*time.Second)
	defer cancel()

	s, err := wd.Host.NewStream(ctx, peerID, protocol.ID("/gxpass/2fasync/1.0.0"))
	if err != nil {
		return err
	}
	defer s.Close()

	// Send request
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(request); err != nil {
		return err
	}

	// Read response
	var response TwoFASyncResponse
	decoder := json.NewDecoder(s)
	if err := decoder.Decode(&response); err != nil {
		return err
	}

	if !response.Accepted {
		return fmt.Errorf("sync rejected: %s", response.Message)
	}

	// Load all 2FA entries
	twoFAFiles, err := storage.List2FAFiles()
	if err != nil {
		return err
	}

	// Send only selected entries
	for _, filename := range twoFAFiles {
		entry, err := storage.Load2FA(filename, keyPassword)
		if err != nil {
			continue // Skip entries that can't be decrypted
		}

		// Check if this entry is in the selected list
		found := false
		for _, selectedName := range entryNames {
			if entry.Name == selectedName {
				found = true
				break
			}
		}
		if !found {
			continue
		}

		// Mark as synced
		wd.Set2FAEntrySynced(peerID, entry.Name, true)

		update := TwoFAEntryUpdate{
			Name:   entry.Name,
			Secret: entry.Secret,
			Issuer: entry.Issuer,
			Action: "add",
		}

		if err := encoder.Encode(update); err != nil {
			// Record failure
			wd.RecordSyncFailure(peerID, entry.Name)
			return err
		}
	}

	return nil
}

// SendAll2FAEntries sends all 2FA entries to a peer for syncing
func (wd *WireguardDevice) SendAll2FAEntries(peerID peer.ID, keyPassword []byte) error {
	// Get peer info
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return fmt.Errorf("peer not found")
	}

	// Create sync request
	request := TwoFASyncRequest{
		SenderName:   wd.IdentityName,
		SenderKey:    cryptolib.EncodePublicKey(wd.PublicKey),
		WireguardIP:  extractLocalWireguardIP(wd.Config),
		Latency:      peerInfo.Latency,
		Timestamp:    time.Now().Unix(),
	}

	// Open stream
	ctx, cancel := context.WithTimeout(wd.ctx, 60*time.Second)
	defer cancel()

	s, err := wd.Host.NewStream(ctx, peerID, protocol.ID("/gxpass/2fasync/1.0.0"))
	if err != nil {
		return err
	}
	defer s.Close()

	// Send request
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(request); err != nil {
		return err
	}

	// Read response
	var response TwoFASyncResponse
	decoder := json.NewDecoder(s)
	if err := decoder.Decode(&response); err != nil {
		return err
	}

	if !response.Accepted {
		return fmt.Errorf("sync rejected: %s", response.Message)
	}

	// Mark as synced (all 2FAs)
	wd.SetSyncedWithPeer(peerID, true)

	// Load all 2FA entries
	twoFAFiles, err := storage.List2FAFiles()
	if err != nil {
		return err
	}

	// Send all entries
	for _, filename := range twoFAFiles {
		entry, err := storage.Load2FA(filename, keyPassword)
		if err != nil {
			continue // Skip entries that can't be decrypted
		}

		// Mark individual entry as synced
		wd.Set2FAEntrySynced(peerID, entry.Name, true)

		update := TwoFAEntryUpdate{
			Name:   entry.Name,
			Secret: entry.Secret,
			Issuer: entry.Issuer,
			Action: "add",
		}

		if err := encoder.Encode(update); err != nil {
			// Record failure
			wd.RecordSyncFailure(peerID, entry.Name)
			return err
		}
	}

	return nil
}

// Send2FAUpdate sends an update for a single 2FA entry
func (wd *WireguardDevice) Send2FAUpdate(peerID peer.ID, entry *storage.TwoFAEntry, action string) error {
	// Check if this specific entry is synced (or all entries if peer-level sync)
	if !wd.IsSyncedWithPeer(peerID) && !wd.Is2FAEntrySynced(peerID, entry.Name) {
		return nil // Not synced, skip update
	}

	// Get peer info
	wd.mutex.RLock()
	_, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()

	if !exists {
		return fmt.Errorf("peer not found")
	}

	// Open stream
	ctx, cancel := context.WithTimeout(wd.ctx, 10*time.Second)
	defer cancel()

	s, err := wd.Host.NewStream(ctx, peerID, protocol.ID("/gxpass/2fasync/1.0.0"))
	if err != nil {
		return err
	}
	defer s.Close()

	// Send update
	update := TwoFAEntryUpdate{
		Name:   entry.Name,
		Secret: entry.Secret,
		Issuer: entry.Issuer,
		Action: action,
	}

	encoder := json.NewEncoder(s)
	err = encoder.Encode(update)
	if err != nil {
		// Record failure
		autoUnsynced := wd.RecordSyncFailure(peerID, entry.Name)
		if autoUnsynced {
			// Log auto-unsync to debug (will be handled by callback)
			twoFASyncCallbacksMutex.RLock()
			updateCallback, exists := twoFASyncUpdateCallbacks[wd.Host.ID()]
			twoFASyncCallbacksMutex.RUnlock()
			if exists {
				updateCallback(peerID, TwoFAEntryUpdate{
					Action: "auto_unsync",
					Name:   entry.Name,
				})
			}
		}
		return err
	}
	return nil
}

// Unsync2FA stops syncing 2FA with a peer (all entries)
func (wd *WireguardDevice) Unsync2FA(peerID peer.ID) {
	wd.SetSyncedWithPeer(peerID, false)
	
	// Clear all entry syncs for this peer
	synced2FAEntriesMutex.Lock()
	peerKey := peerID.String()
	delete(synced2FAEntries, peerKey)
	synced2FAEntriesMutex.Unlock()
	
	// Clear failure counts
	syncFailureCountsMutex.Lock()
	delete(syncFailureCounts, peerKey)
	syncFailureCountsMutex.Unlock()
}

// Unsync2FAEntry stops syncing a specific 2FA entry with a peer
func (wd *WireguardDevice) Unsync2FAEntry(peerID peer.ID, entryName string) {
	wd.Set2FAEntrySynced(peerID, entryName, false)
	
	// Check if all entries are unsynced, then unsync peer entirely
	synced2FAEntriesMutex.RLock()
	hasSyncedEntries := false
	peerKey := peerID.String()
	if entries, exists := synced2FAEntries[peerKey]; exists {
		for _, synced := range entries {
			if synced {
				hasSyncedEntries = true
				break
			}
		}
	}
	synced2FAEntriesMutex.RUnlock()
	
	if !hasSyncedEntries {
		wd.SetSyncedWithPeer(peerID, false)
	}
}
