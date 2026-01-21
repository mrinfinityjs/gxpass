package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	fynestorage "fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"gxpass/internal/storage"
	cryptolib "gxpass/internal/crypto"
	wgmanager "gxpass/internal/wireguard"
)

// WireguardTab represents the WireGuard management tab
type WireguardTab struct {
	window              fyne.Window
	loadedKeyLabel      *widget.Label
	configList          *widget.List
	configs             []string
	selectedIndex       int
	nameEntry           *widget.Entry // Name field for new/existing configs
	configEditor        *widget.Entry
	peerList            *widget.List
	peers               []*wgmanager.PeerInfo
	selectedPeerIndex   int
	peerStatsLabel      *widget.Label
	statisticsLabel     *widget.Label
	saveBtn             *widget.Button
	restoreBtn          *widget.Button
	connectBtn          *widget.Button
	loadedKeyPath       string
	loadedKeyPassword   string
	loadedKeyFullPath   string
	currentConfig       string // Current config content in editor
	currentConfigFile   string // Current config filename
	deviceManager       *wgmanager.DeviceManager
	updateTimer         *time.Timer
	pingTimer           *time.Timer
}

// NewWireguardTab creates a new WireGuard tab
func NewWireguardTab(window fyne.Window) fyne.CanvasObject {
	wgt := &WireguardTab{
		window:        window,
		deviceManager: wgmanager.GetDeviceManager(),
	}
	return wgt.buildUI()
}

func (wgt *WireguardTab) buildUI() fyne.CanvasObject {
	// Loaded key label
	wgt.loadedKeyLabel = widget.NewLabel("No key loaded")
	
	// Config list on the left
	wgt.configList = widget.NewList(
		func() int {
			return len(wgt.configs)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < widget.ListItemID(len(wgt.configs)) {
				obj.(*widget.Label).SetText(wgt.configs[id])
			}
		},
	)
	wgt.configList.OnSelected = func(id widget.ListItemID) {
		wgt.selectedIndex = int(id)
		wgt.loadConfigIntoEditor()
	}
	wgt.selectedIndex = -1
	
	// Name entry field above the config editor
	nameLabel := widget.NewLabel("Name:")
	wgt.nameEntry = widget.NewEntry()
	wgt.nameEntry.SetPlaceHolder("Enter config name...")
	
	// Config editor in the middle (multi-line)
	wgt.configEditor = widget.NewMultiLineEntry()
	wgt.configEditor.SetPlaceHolder("Paste WireGuard config here or select an existing config to view/edit...")
	
	// Peer list on the right
	wgt.peerList = widget.NewList(
		func() int {
			return len(wgt.peers)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < widget.ListItemID(len(wgt.peers)) {
				peer := wgt.peers[id]
				displayText := peer.Name
				if displayText == "" {
					displayText = peer.ID.String()[:8]
				}
				// Format as <name>@<wireguard_ip>
				if peer.WireguardIP != "" {
					displayText = fmt.Sprintf("%s@%s", displayText, peer.WireguardIP)
				}
				obj.(*widget.Label).SetText(displayText)
			}
		},
	)
	wgt.peerList.OnSelected = func(id widget.ListItemID) {
		wgt.selectedPeerIndex = int(id)
		wgt.updatePeerStats()
	}
	wgt.selectedPeerIndex = -1
	
	// Peer stats label
	wgt.peerStatsLabel = widget.NewLabel("Select a peer to view stats")
	wgt.peerStatsLabel.Wrapping = fyne.TextWrapWord
	
	// Statistics label
	wgt.statisticsLabel = widget.NewLabel("Peers: 0")
	wgt.statisticsLabel.Wrapping = fyne.TextWrapWord
	
	// Buttons
	wgt.saveBtn = widget.NewButton("Save", func() {
		wgt.saveConfig()
	})
	
	wgt.restoreBtn = widget.NewButton("Restore", func() {
		wgt.restoreConfig()
	})
	
	wgt.connectBtn = widget.NewButton("Connect", func() {
		wgt.connectConfig()
	})
	
	// Key refresh button
	keyRefreshBtn := widget.NewButton("🔄", func() {
		wgt.promptForKeyOnLaunch()
	})
	
	// Refresh button
	refreshBtn := widget.NewButton("Refresh", func() {
		wgt.refreshConfigList()
	})
	
	// Left side: config list and statistics
	leftContainer := container.NewBorder(
		nil,
		wgt.statisticsLabel,
		nil,
		nil,
		wgt.configList,
	)
	
	// Middle: name field and config editor
	nameContainer := container.NewVBox(
		nameLabel,
		wgt.nameEntry,
	)
	
	editorContainer := container.NewBorder(
		nameContainer,
		container.NewHBox(wgt.saveBtn, wgt.restoreBtn, wgt.connectBtn),
		nil,
		nil,
		wgt.configEditor,
	)
	
	// Right side: peer list and stats
	peerLabel := widget.NewLabel("Peers:")
	peerContainer := container.NewBorder(
		peerLabel,
		wgt.peerStatsLabel,
		nil,
		nil,
		wgt.peerList,
	)
	
	// Three-way split: config list | editor | peer list
	leftRightSplit := container.NewHSplit(leftContainer, editorContainer)
	leftRightSplit.SetOffset(0.25) // 25% left, 75% right
	
	mainSplit := container.NewHSplit(leftRightSplit, peerContainer)
	mainSplit.SetOffset(0.7) // 70% left (config list + editor), 30% right (peer list)
	
	splitContainer := mainSplit
	
	// Top container
	topContainer := container.NewVBox(
		container.NewBorder(nil, nil, widget.NewLabel("Loaded Key:"), keyRefreshBtn, wgt.loadedKeyLabel),
		refreshBtn,
	)
	
	content := container.NewBorder(
		topContainer,
		nil,
		nil,
		nil,
		splitContainer,
	)
	
	// Initial refresh
	wgt.refreshConfigList()
	
	// Don't prompt on launch - only prompt when tab is selected
	// This will be handled by checkAndPromptForKey()
	
	// Start update timer for statistics
	wgt.startUpdateTimer()
	
	// Start ping timer for latency updates
	wgt.startPingTimer()
	
	return content
}

// startUpdateTimer starts a timer to update statistics periodically
func (wgt *WireguardTab) startUpdateTimer() {
	if wgt.updateTimer != nil {
		wgt.updateTimer.Stop()
	}
	
	wgt.updateTimer = time.NewTimer(2 * time.Second)
	go func() {
		for range wgt.updateTimer.C {
			wgt.updateStatistics()
			wgt.updateTimer.Reset(2 * time.Second)
		}
	}()
}

// refreshConfigList refreshes the list of WireGuard configs and auto-connects to all
func (wgt *WireguardTab) refreshConfigList() {
	// If no key is loaded, don't show any configs
	if wgt.loadedKeyPassword == "" {
		wgt.configs = []string{}
		wgt.configList.Refresh()
		wgt.statisticsLabel.SetText("Peers: 0")
		return
	}
	
	files, err := storage.ListWireguardConfigs()
	if err != nil {
		dialog.ShowError(err, wgt.window)
		return
	}
	
	// Filter out configs that can't be decrypted with the current key
	validConfigs := []string{}
	for _, filename := range files {
		configContent, err := storage.LoadWireguardConfig(filename, []byte(wgt.loadedKeyPassword))
		if err != nil {
			// Skip configs that can't be decrypted
			continue
		}
		validConfigs = append(validConfigs, filename)
		
		// Auto-connect to each valid config
		configName := strings.TrimSuffix(filename, ".gxp")
		wgt.autoConnectConfig(configName, configContent)
	}
	
	wgt.configs = validConfigs
	wgt.configList.Refresh()
	
	// Update statistics
	wgt.updateStatistics()
}

// loadConfigIntoEditor loads the selected config into the editor and auto-connects
func (wgt *WireguardTab) loadConfigIntoEditor() {
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		wgt.configEditor.SetText("")
		wgt.nameEntry.SetText("")
		wgt.currentConfigFile = ""
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	
	// Check if key is loaded
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		return
	}
	
	// Load and decrypt config
	configContent, err := storage.LoadWireguardConfig(filename, []byte(wgt.loadedKeyPassword))
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to load config: %w", err), wgt.window)
		return
	}
	
	// Extract name from filename (remove .gxp extension)
	name := strings.TrimSuffix(filename, ".gxp")
	wgt.nameEntry.SetText(name)
	wgt.configEditor.SetText(configContent)
	wgt.currentConfig = configContent
	wgt.currentConfigFile = filename
	
	// Automatically connect after successful config load
	wgt.autoConnectConfig(name, configContent)
	
	// Refresh peer list
	wgt.refreshPeerList()
}

// saveConfig saves the current config
func (wgt *WireguardTab) saveConfig() {
	// Get name from name entry
	name := strings.TrimSpace(wgt.nameEntry.Text)
	if name == "" {
		dialog.ShowInformation("Error", "Please enter a name for the config", wgt.window)
		return
	}
	
	// Get current editor content
	configContent := strings.TrimSpace(wgt.configEditor.Text)
	if configContent == "" {
		dialog.ShowInformation("Error", "Please enter a WireGuard config", wgt.window)
		return
	}
	
	// Check if key is loaded, prompt if not
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return // User cancelled
		}
	}
	
	// Save encrypted config (will create new or overwrite existing)
	if err := storage.StoreWireguardConfig(name, configContent, []byte(wgt.loadedKeyPassword)); err != nil {
		dialog.ShowError(fmt.Errorf("failed to save config: %w", err), wgt.window)
		return
	}
	
	// Update current config file reference
	wgt.currentConfigFile = name + ".gxp"
	wgt.currentConfig = configContent
	
	// Auto-connect to the saved config
	wgt.autoConnectConfig(name, configContent)
	
	// Refresh the config list to show the new/updated config
	wgt.refreshConfigList()
	
	// Find and select the saved config in the list
	for i, filename := range wgt.configs {
		if filename == wgt.currentConfigFile {
			wgt.selectedIndex = i
			wgt.configList.Select(widget.ListItemID(i))
			break
		}
	}
	
	dialog.ShowInformation("Success", fmt.Sprintf("Config '%s' saved and connected successfully", name), wgt.window)
}

// restoreConfig restores the original config from disk
func (wgt *WireguardTab) restoreConfig() {
	// Get name from name entry to determine which config to restore
	name := strings.TrimSpace(wgt.nameEntry.Text)
	if name == "" {
		dialog.ShowInformation("Error", "Please enter a config name to restore", wgt.window)
		return
	}
	
	// Check if key is loaded, prompt if not
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return // User cancelled
		}
	}
	
	// Determine filename
	filename := name + ".gxp"
	
	// Try to load the config
	configContent, err := storage.LoadWireguardConfig(filename, []byte(wgt.loadedKeyPassword))
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to load config: %w", err), wgt.window)
		return
	}
	
	// Load config into editor
	wgt.nameEntry.SetText(name)
	wgt.configEditor.SetText(configContent)
	wgt.currentConfig = configContent
	wgt.currentConfigFile = filename
	
	// Select the config in the list if it exists
	for i, fname := range wgt.configs {
		if fname == filename {
			wgt.selectedIndex = i
			wgt.configList.Select(widget.ListItemID(i))
			break
		}
	}
}

// autoConnectConfig automatically connects to a WireGuard config if not already connected
func (wgt *WireguardTab) autoConnectConfig(configName, configContent string) {
	// Ensure device manager is initialized
	if wgt.deviceManager == nil {
		wgt.deviceManager = wgmanager.GetDeviceManager()
	}
	
	// Check if device already exists and is connected
	if existingDevice, exists := wgt.deviceManager.GetDevice(configName); exists {
		if existingDevice.IsConnected() {
			// Already connected, verify connection
			wgt.verifyConnection(configName)
			return
		}
	}
	
	// Check if key is loaded
	if wgt.loadedKeyPassword == "" {
		return // Can't connect without key
	}
	
	// Load private key for signing
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		return
	}
	
	keyFilePath := filepath.Join(keysDir, wgt.loadedKeyPath)
	encryptedKey, err := os.ReadFile(keyFilePath)
	if err != nil {
		return
	}
	
	privateKey, err := cryptolib.DecryptPrivateKey(encryptedKey, []byte(wgt.loadedKeyPassword))
	if err != nil {
		return
	}
	
	// Create new WireGuard device with peer discovery and signing capability
	device, err := wgmanager.NewWireguardDevice(configName, configContent, wgt.loadedKeyPath, privateKey)
	if err != nil {
		return // Silently fail for auto-connect
	}
	
	// Connect the device
	if err := device.Connect(); err != nil {
		device.Disconnect()
		return
	}
	
	// Add to manager
	wgt.deviceManager.AddDevice(configName, device)
	
	// Verify connection
	wgt.verifyConnection(configName)
	
	// Update statistics
	wgt.updateStatistics()
}

// verifyConnection verifies that a WireGuard connection is established
func (wgt *WireguardTab) verifyConnection(configName string) {
	if wgt.deviceManager == nil {
		return
	}
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists {
		return
	}
	
	// Check if device is connected
	if !device.IsConnected() {
		// Try to reconnect
		device.Connect()
		return
	}
	
	// Verify device is operational by checking if it has a device instance
	if device.Device == nil {
		// Device not properly initialized, try to reconnect
		device.Connect()
		return
	}
	
	// Connection verified
	wgt.updateStatistics()
}

// connectConfig connects to the selected WireGuard config
func (wgt *WireguardTab) connectConfig() {
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a config to connect", wgt.window)
		return
	}
	
	// Ensure device manager is initialized
	if wgt.deviceManager == nil {
		wgt.deviceManager = wgmanager.GetDeviceManager()
	}
	
	// Check if key is loaded
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return // User cancelled
		}
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	// Check if device already exists
	if existingDevice, exists := wgt.deviceManager.GetDevice(configName); exists {
		if existingDevice.IsConnected() {
			// Disconnect if already connected
			// Remove device from manager first to prevent issues
			wgt.deviceManager.RemoveDevice(configName)
			wgt.connectBtn.SetText("Connect")
			wgt.updateStatistics()
			wgt.refreshPeerList()
			return
		}
	}
	
	// Load config content
	configContent, err := storage.LoadWireguardConfig(filename, []byte(wgt.loadedKeyPassword))
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to load config: %w", err), wgt.window)
		return
	}
	
	// Load private key for signing
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to get keys directory: %w", err), wgt.window)
		return
	}
	
	keyFilePath := filepath.Join(keysDir, wgt.loadedKeyPath)
	encryptedKey, err := os.ReadFile(keyFilePath)
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to read key file: %w", err), wgt.window)
		return
	}
	
	privateKey, err := cryptolib.DecryptPrivateKey(encryptedKey, []byte(wgt.loadedKeyPassword))
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to decrypt private key: %w", err), wgt.window)
		return
	}
	
	// Create new WireGuard device with peer discovery and signing capability
	device, err := wgmanager.NewWireguardDevice(configName, configContent, wgt.loadedKeyPath, privateKey)
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to create device: %w", err), wgt.window)
		return
	}
	
	// Connect the device
	if err := device.Connect(); err != nil {
		dialog.ShowError(fmt.Errorf("failed to connect: %w", err), wgt.window)
		device.Disconnect()
		return
	}
	
	// Add to manager
	wgt.deviceManager.AddDevice(configName, device)
	
	// Verify connection
	wgt.verifyConnection(configName)
	
	wgt.connectBtn.SetText("Disconnect")
	wgt.updateStatistics()
	dialog.ShowInformation("Success", fmt.Sprintf("Connected to %s", configName), wgt.window)
}

// updateStatistics updates the peer statistics
func (wgt *WireguardTab) updateStatistics() {
	// Check if device manager is initialized
	if wgt.deviceManager == nil {
		wgt.statisticsLabel.SetText("Peers: 0")
		return
	}
	
	// Trigger peer discovery on same network (helps discover peers on same WireGuard network)
	wgt.deviceManager.DiscoverPeersOnSameNetwork()
	
	// Get total peer count from all connected devices
	totalPeers := wgt.deviceManager.GetTotalPeerCount()
	
	// Also get per-device info with peer details
	devices := wgt.deviceManager.GetAllDevices()
	var statusParts []string
	for name, device := range devices {
		if device.IsConnected() {
			peerCount := device.GetPeerCount()
			peerDetails := fmt.Sprintf("%s: %d peers", name, peerCount)
			
			statusParts = append(statusParts, peerDetails)
		}
	}
	
	if len(statusParts) > 0 {
		wgt.statisticsLabel.SetText(fmt.Sprintf("Total Peers: %d\n%s", totalPeers, strings.Join(statusParts, "\n")))
	} else {
		wgt.statisticsLabel.SetText(fmt.Sprintf("Total Peers: %d", totalPeers))
	}
	
	// Update connect button text based on selection
	if wgt.selectedIndex >= 0 && wgt.selectedIndex < len(wgt.configs) {
		filename := wgt.configs[wgt.selectedIndex]
		configName := strings.TrimSuffix(filename, ".gxp")
		if device, exists := wgt.deviceManager.GetDevice(configName); exists {
			// Verify connection status
			if device.IsConnected() && device.Device != nil {
				wgt.connectBtn.SetText("Disconnect")
			} else {
				wgt.connectBtn.SetText("Connect")
			}
		} else {
			wgt.connectBtn.SetText("Connect")
		}
	} else {
		wgt.connectBtn.SetText("Connect")
	}
}

// promptForKeyOnLaunch prompts user to load a key file
func (wgt *WireguardTab) promptForKeyOnLaunch() {
	// Ensure directories exist
	if err := storage.EnsureDirectories(); err != nil {
		dialog.ShowError(err, wgt.window)
		return
	}
	
	// Get keys directory
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		dialog.ShowError(err, wgt.window)
		return
	}
	
	// Convert keys directory to ListableURI
	keysURI := fynestorage.NewFileURI(keysDir)
	listableURI, err := fynestorage.ListerForURI(keysURI)
	if err != nil {
		listableURI = nil
	}
	
	// Create file dialog with keys directory as starting location
	fileDialog := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			return
		}
		if reader == nil {
			return
		}
		defer reader.Close()
		
		keyFilePath := reader.URI().Path()
		
		// Get relative path for storage
		keysDir, _ := storage.GetKeysDir()
		relPath, err := filepath.Rel(keysDir, keyFilePath)
		if err != nil {
			relPath = filepath.Base(keyFilePath)
		}
		
		// Now prompt for password with retry
		showKeyPasswordDialog(wgt.window, keyFilePath, func(password string) {
			wgt.loadedKeyPath = relPath
			wgt.loadedKeyPassword = password
			wgt.loadedKeyFullPath = keyFilePath
			wgt.loadedKeyLabel.SetText(filepath.Base(keyFilePath))
			wgt.refreshConfigList()
		}, func() {
			// On failure, allow user to select different key
			wgt.promptForKeyOnLaunch()
		})
	}, wgt.window)
	
	// Set the starting location to keys directory if we have a listable URI
	if listableURI != nil {
		fileDialog.SetLocation(listableURI)
	}
	fileDialog.Show()
}

// checkAndPromptForKey checks if key is loaded and prompts if not
func (wgt *WireguardTab) checkAndPromptForKey() {
	if wgt.loadedKeyPath == "" || wgt.loadedKeyPassword == "" {
		wgt.promptForKeyOnLaunch()
	}
}

// startPingTimer starts a timer to ping peers and update latency
func (wgt *WireguardTab) startPingTimer() {
	if wgt.pingTimer != nil {
		wgt.pingTimer.Stop()
	}
	
	wgt.pingTimer = time.NewTimer(160 * time.Second)
	go func() {
		for range wgt.pingTimer.C {
			wgt.pingAllPeers()
			wgt.pingTimer.Reset(160 * time.Second)
		}
	}()
}

// refreshPeerList refreshes the peer list for the selected config
func (wgt *WireguardTab) refreshPeerList() {
	if wgt.deviceManager == nil {
		wgt.peers = []*wgmanager.PeerInfo{}
		if wgt.peerList != nil {
			wgt.peerList.Refresh()
		}
		return
	}
	
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		wgt.peers = []*wgmanager.PeerInfo{}
		if wgt.peerList != nil {
			wgt.peerList.Refresh()
		}
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		wgt.peers = []*wgmanager.PeerInfo{}
		if wgt.peerList != nil {
			wgt.peerList.Refresh()
		}
		return
	}
	
	// Get all peers for this device
	oldPeerCount := len(wgt.peers)
	wgt.peers = device.GetAllPeers()
	newPeerCount := len(wgt.peers)
	
	// Log new peer discoveries
	if newPeerCount > oldPeerCount {
		debugLog := GetDebugLog()
		for _, peerInfo := range wgt.peers {
			if peerInfo.Name != "" {
				publicKeyStr := cryptolib.EncodePublicKey(peerInfo.PublicKey)
				debugLog.AddPeerDiscovery(peerInfo.Name, publicKeyStr)
			}
		}
	}
	
	if wgt.peerList != nil {
		wgt.peerList.Refresh()
	}
}

// updatePeerStats updates the peer statistics display
func (wgt *WireguardTab) updatePeerStats() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		wgt.peerStatsLabel.SetText("Select a peer to view stats")
		return
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	statsText := fmt.Sprintf("Peer: %s\n", peer.Name)
	if peer.Name == "" {
		statsText = fmt.Sprintf("Peer: %s\n", peer.ID.String()[:16])
	}
	statsText += fmt.Sprintf("ID: %s\n", peer.ID.String()[:16])
	statsText += fmt.Sprintf("Address: %s\n", peer.Address)
	
	// Show public key (first 32 chars for readability)
	publicKeyStr := cryptolib.EncodePublicKey(peer.PublicKey)
	if len(publicKeyStr) > 32 {
		statsText += fmt.Sprintf("Public Key: %s...\n", publicKeyStr[:32])
	} else {
		statsText += fmt.Sprintf("Public Key: %s\n", publicKeyStr)
	}
	
	if peer.Latency > 0 {
		statsText += fmt.Sprintf("Latency: %v\n", peer.Latency)
	} else {
		statsText += "Latency: Not measured\n"
	}
	
	statsText += fmt.Sprintf("Last Seen: %s\n", peer.LastSeen.Format("15:04:05"))
	if !peer.LastPing.IsZero() {
		statsText += fmt.Sprintf("Last Ping: %s", peer.LastPing.Format("15:04:05"))
	}
	
	wgt.peerStatsLabel.SetText(statsText)
}

// pingAllPeers pings all peers for all connected devices
func (wgt *WireguardTab) pingAllPeers() {
	if wgt.deviceManager == nil {
		return
	}
	
	devices := wgt.deviceManager.GetAllDevices()
	debugLog := GetDebugLog()
	
	for _, device := range devices {
		// Only ping peers if the device is still connected
		if !device.IsConnected() {
			continue
		}
		
		peers := device.GetAllPeers()
		for _, peerInfo := range peers {
			latency, err := device.PingPeer(peerInfo.ID)
			if err != nil {
				debugLog.AddError(fmt.Errorf("ping failed for %s: %w", peerInfo.Name, err))
				continue
			}
			
			debugLog.AddLatencyUpdate(peerInfo.Name, latency)
		}
	}
	
	// Update peer stats if a peer is selected
	if wgt.selectedPeerIndex >= 0 {
		wgt.updatePeerStats()
	}
	
	// Refresh peer list to show updated latency
	wgt.refreshPeerList()
}
