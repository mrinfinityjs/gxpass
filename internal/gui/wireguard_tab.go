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
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/pquerna/otp/totp"
)

// Synced2FAEntryDisplay represents a synced 2FA entry in the UI
type Synced2FAEntryDisplay struct {
	SenderKeyFile string
	Name          string
	Issuer        string
	Code          string
	TimeLeft      int
	Secret        string
	lastTimeStep  int64
}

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
	transferButtons      fyne.CanvasObject // Container for file transfer buttons
	fileBtn              *widget.Button
	dirBtn               *widget.Button
	passBtn              *widget.Button
	twoFABtn             *widget.Button
	sync2FABtn           *widget.Button // Sync All My 2FAs / Unsync All My 2FAs button
	syncSelectedBtn      *widget.Button // Sync Selected 2FAs button
	transferHistory      []string // History of successful transfers
	synced2FAList        *widget.List // List of synced 2FA entries
	synced2FAEntries     []*Synced2FAEntryDisplay // Synced 2FA entries
	synced2FASenders     []string // List of senders with synced 2FA
	synced2FASenderList  *widget.List // List of senders
	selectedSenderIndex   int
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
		// Show transfer buttons when peer is selected
		if wgt.selectedPeerIndex >= 0 && wgt.selectedPeerIndex < len(wgt.peers) {
			wgt.transferButtons.Show()
			wgt.updateSyncButtonText()
		} else {
			wgt.transferButtons.Hide()
			wgt.sync2FABtn.Hide()
			wgt.syncSelectedBtn.Hide()
		}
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
	
	editorTopContainer := container.NewBorder(
		nameContainer,
		container.NewHBox(wgt.saveBtn, wgt.restoreBtn, wgt.connectBtn),
		nil,
		nil,
		wgt.configEditor,
	)
	
	// Transfer buttons (initially hidden)
	wgt.fileBtn = widget.NewButton("📄 File", func() {
		wgt.sendFileToPeer()
	})
	wgt.dirBtn = widget.NewButton("📁 Directory", func() {
		wgt.sendDirectoryToPeer()
	})
	wgt.passBtn = widget.NewButton("🔑 Pass", func() {
		wgt.sendPassToPeer()
	})
	wgt.twoFABtn = widget.NewButton("🔐 2FA", func() {
		wgt.send2FAToPeer()
	})
	
	// Sync All My 2FAs button
	wgt.sync2FABtn = widget.NewButton("Sync All My 2FAs", func() {
		wgt.syncAll2FAs()
	})
	wgt.sync2FABtn.Hide() // Hide initially
	
	// Sync Selected 2FAs button
	wgt.syncSelectedBtn = widget.NewButton("Sync Selected 2FAs", func() {
		wgt.syncSelected2FAs()
	})
	wgt.syncSelectedBtn.Hide() // Hide initially
	
	wgt.transferButtons = container.NewVBox(
		wgt.fileBtn,
		wgt.dirBtn,
		wgt.passBtn,
		wgt.twoFABtn,
		wgt.sync2FABtn,
		wgt.syncSelectedBtn,
	)
	wgt.transferButtons.Hide() // Hide initially
	
	// Synced 2FA sender list
	wgt.synced2FASenderList = widget.NewList(
		func() int {
			return len(wgt.synced2FASenders)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < widget.ListItemID(len(wgt.synced2FASenders)) {
				obj.(*widget.Label).SetText(wgt.synced2FASenders[id])
			}
		},
	)
	wgt.synced2FASenderList.OnSelected = func(id widget.ListItemID) {
		wgt.selectedSenderIndex = int(id)
		wgt.refreshSynced2FAList()
	}
	wgt.selectedSenderIndex = -1
	
	// Synced 2FA list
	wgt.synced2FAList = widget.NewList(
		func() int {
			return len(wgt.synced2FAEntries)
		},
		func() fyne.CanvasObject {
			// Create template with sender, name, code, copy button, and unsync button
			senderLabel := widget.NewLabel("Sender")
			nameLabel := widget.NewLabel("Name")
			codeLabel := widget.NewLabel("000000")
			codeLabel.TextStyle = fyne.TextStyle{Bold: true, Monospace: true}
			copyBtn := widget.NewButton("Copy", func() {})
			unsyncBtn := widget.NewButton("Unsync", func() {})
			
			return container.NewVBox(
				container.NewHBox(senderLabel, widget.NewLabel(" - "), nameLabel),
				container.NewHBox(codeLabel, copyBtn, unsyncBtn),
			)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id >= widget.ListItemID(len(wgt.synced2FAEntries)) {
				return
			}
			entry := wgt.synced2FAEntries[id]
			box := obj.(*fyne.Container)
			
			// Update sender and name
			nameBox := box.Objects[0].(*fyne.Container)
			senderLabel := nameBox.Objects[0].(*widget.Label)
			nameLabel := nameBox.Objects[2].(*widget.Label)
			senderLabel.SetText(entry.SenderKeyFile)
			nameLabel.SetText(entry.Name)
			
			// Update code, copy button, and unsync button
			codeBox := box.Objects[1].(*fyne.Container)
			codeLabel := codeBox.Objects[0].(*widget.Label)
			copyBtn := codeBox.Objects[1].(*widget.Button)
			unsyncBtn := codeBox.Objects[2].(*widget.Button)
			codeLabel.SetText(entry.Code)
			copyBtn.OnTapped = func() {
				wgt.copySynced2FACode(id)
			}
			unsyncBtn.OnTapped = func() {
				wgt.unsync2FAEntry(id)
			}
		},
	)
	
	// Right side: peer list and stats with transfer buttons
	peerLabel := widget.NewLabel("Peers:")
	bottomContainer := container.NewVBox(
		wgt.peerStatsLabel,
		wgt.transferButtons,
	)
	peerContainer := container.NewBorder(
		peerLabel,
		bottomContainer,
		nil,
		nil,
		wgt.peerList,
	)
	
	// Synced 2FA section (under the editor)
	synced2FALabel := widget.NewLabel("Synced 2FA:")
	synced2FAContainer := container.NewBorder(
		synced2FALabel,
		nil,
		nil,
		nil,
		container.NewHSplit(wgt.synced2FASenderList, wgt.synced2FAList),
	)
	
	// Middle column: editor on top, synced 2FA below
	editorContainer := container.NewVSplit(editorTopContainer, synced2FAContainer)
	editorContainer.SetOffset(0.6) // 60% editor, 40% synced 2FA
	
	// Three-way split: config list | (editor + synced 2FA) | peer list
	leftRightSplit := container.NewHSplit(leftContainer, editorContainer)
	leftRightSplit.SetOffset(0.25) // 25% left, 75% middle
	
	mainSplit := container.NewHSplit(leftRightSplit, peerContainer)
	mainSplit.SetOffset(0.7) // 70% left (config list + editor + synced 2FA), 30% right (peer list)
	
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
	
	// Set up file transfer callbacks
	wgt.setupFileTransferCallbacks()
	
	// Set up 2FA sync callbacks
	wgt.setup2FASyncCallbacks()
	
	// Check for synced 2FAs and show notification
	wgt.checkSynced2FANotification()
	
	// Refresh synced 2FA senders
	wgt.refreshSynced2FASenders()
	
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
	
	// Set up file transfer callbacks for this device
	device.SetFileTransferCallback(func(peerID peer.ID, request wgmanager.FileTransferRequest) (bool, error) {
		return wgt.handleFileTransferRequest(peerID, request)
	})
	device.SetFileTransferProgressCallback(func(peerID peer.ID, progress wgmanager.FileTransferProgress) {
		wgt.handleFileTransferProgress(peerID, progress)
	})
	
	// Set up 2FA sync callbacks for this device
	device.SetTwoFASyncCallback(func(peerID peer.ID, request wgmanager.TwoFASyncRequest) (bool, error) {
		return wgt.handle2FASyncRequest(peerID, request)
	})
	device.SetTwoFASyncUpdateCallback(func(peerID peer.ID, entry wgmanager.TwoFAEntryUpdate) {
		wgt.handle2FASyncUpdate(peerID, entry)
	})
	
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

// setupFileTransferCallbacks sets up callbacks for file transfer requests and progress
func (wgt *WireguardTab) setupFileTransferCallbacks() {
	if wgt.deviceManager == nil {
		return
	}
	
	devices := wgt.deviceManager.GetAllDevices()
	for _, device := range devices {
		// Set file transfer request callback
		device.SetFileTransferCallback(func(peerID peer.ID, request wgmanager.FileTransferRequest) (bool, error) {
			return wgt.handleFileTransferRequest(peerID, request)
		})
		
		// Set file transfer progress callback
		device.SetFileTransferProgressCallback(func(peerID peer.ID, progress wgmanager.FileTransferProgress) {
			wgt.handleFileTransferProgress(peerID, progress)
		})
	}
}

// handleFileTransferRequest shows a dialog to accept/decline file transfer
func (wgt *WireguardTab) handleFileTransferRequest(peerID peer.ID, request wgmanager.FileTransferRequest) (bool, error) {
	// Get peer info
	var peerName string
	if wgt.deviceManager != nil {
		devices := wgt.deviceManager.GetAllDevices()
		for _, device := range devices {
			peers := device.GetAllPeers()
			for _, peer := range peers {
				if peer.ID == peerID {
					peerName = peer.Name
					break
				}
			}
		}
	}
	
	if peerName == "" {
		peerName = peerID.String()[:16]
	}
	
	// Create dialog content
	message := fmt.Sprintf("File Transfer Request from %s\n\n", peerName)
	message += fmt.Sprintf("Type: %s\n", request.Type)
	message += fmt.Sprintf("Filename: %s\n", request.Filename)
	message += fmt.Sprintf("Size: %s\n", formatBytes(request.Size))
	message += fmt.Sprintf("Sender: %s\n", request.SenderName)
	message += fmt.Sprintf("WireGuard IP: %s\n", request.WireguardIP)
	message += fmt.Sprintf("Latency: %v\n", request.Latency)
	
	// Use channel to get result from dialog
	resultChan := make(chan bool, 1)
	
	// Show dialog (non-blocking, uses callback)
	dialog.ShowConfirm("File Transfer Request", message, func(accept bool) {
		resultChan <- accept
	}, wgt.window)
	
	// Wait for user response (with timeout)
	select {
	case accepted := <-resultChan:
		return accepted, nil
	case <-time.After(30 * time.Second):
		// Timeout - reject transfer
		return false, fmt.Errorf("transfer request timeout")
	}
}

// handleFileTransferProgress updates progress and shows progress dialog
func (wgt *WireguardTab) handleFileTransferProgress(peerID peer.ID, progress wgmanager.FileTransferProgress) {
	debugLog := GetDebugLog()
	
	if progress.Error != "" {
		debugLog.AddError(fmt.Errorf("File transfer error: %s", progress.Error))
		return
	}
	
	if progress.Completed {
		debugLog.Add(fmt.Sprintf("File transfer completed: %s/%s", formatBytes(progress.BytesSent), formatBytes(progress.TotalBytes)))
		return
	}
	
	// Update debug log with progress
	progressMsg := fmt.Sprintf("Transfer: %s/%s (%.2f%%), %.2f KB/s, Latency: %v",
		formatBytes(progress.BytesSent),
		formatBytes(progress.TotalBytes),
		float64(progress.BytesSent)/float64(progress.TotalBytes)*100,
		progress.Bandwidth/1024,
		progress.Latency)
	debugLog.Add(progressMsg)
}

// sendFileToPeer sends a file to the selected peer
func (wgt *WireguardTab) sendFileToPeer() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		dialog.ShowInformation("Error", "Please select a peer", wgt.window)
		return
	}
	
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return
		}
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a WireGuard config", wgt.window)
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		dialog.ShowInformation("Error", "WireGuard config is not connected", wgt.window)
		return
	}
	
	// Show file dialog
	fileDialog := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil || reader == nil {
			return
		}
		defer reader.Close()
		
		filePath := reader.URI().Path()
		
		// Send file
		go func() {
			if err := device.SendFile(peer.ID, filePath, []byte(wgt.loadedKeyPassword)); err != nil {
				dialog.ShowError(err, wgt.window)
				debugLog := GetDebugLog()
				debugLog.AddError(err)
			} else {
				wgt.transferHistory = append(wgt.transferHistory, fmt.Sprintf("File: %s -> %s", filepath.Base(filePath), peer.Name))
				debugLog := GetDebugLog()
				debugLog.Add(fmt.Sprintf("File sent successfully: %s to %s", filepath.Base(filePath), peer.Name))
			}
		}()
	}, wgt.window)
	
	fileDialog.Show()
}

// sendDirectoryToPeer sends a directory to the selected peer
func (wgt *WireguardTab) sendDirectoryToPeer() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		dialog.ShowInformation("Error", "Please select a peer", wgt.window)
		return
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a WireGuard config", wgt.window)
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		dialog.ShowInformation("Error", "WireGuard config is not connected", wgt.window)
		return
	}
	
	// Show directory dialog
	fileDialog := dialog.NewFolderOpen(func(list fyne.ListableURI, err error) {
		if err != nil || list == nil {
			return
		}
		
		dirPath := list.Path()
		
		// Send directory
		go func() {
			if err := device.SendDirectory(peer.ID, dirPath); err != nil {
				dialog.ShowError(err, wgt.window)
				debugLog := GetDebugLog()
				debugLog.AddError(err)
			} else {
				wgt.transferHistory = append(wgt.transferHistory, fmt.Sprintf("Directory: %s -> %s", filepath.Base(dirPath), peer.Name))
				debugLog := GetDebugLog()
				debugLog.Add(fmt.Sprintf("Directory sent successfully: %s to %s", filepath.Base(dirPath), peer.Name))
			}
		}()
	}, wgt.window)
	
	fileDialog.Show()
}

// sendPassToPeer sends a password entry to the selected peer
func (wgt *WireguardTab) sendPassToPeer() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		dialog.ShowInformation("Error", "Please select a peer", wgt.window)
		return
	}
	
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return
		}
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a WireGuard config", wgt.window)
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		dialog.ShowInformation("Error", "WireGuard config is not connected", wgt.window)
		return
	}
	
	// List password files
	passFiles, err := storage.ListPasswordFiles()
	if err != nil {
		dialog.ShowError(err, wgt.window)
		return
	}
	
	// Filter valid password files
	validPassFiles := []string{}
	for _, passFile := range passFiles {
		_, err := storage.LoadPassword(passFile, []byte(wgt.loadedKeyPassword))
		if err == nil {
			validPassFiles = append(validPassFiles, strings.TrimSuffix(passFile, ".gxp"))
		}
	}
	
	if len(validPassFiles) == 0 {
		dialog.ShowInformation("Error", "No password entries available", wgt.window)
		return
	}
	
	// Show selection dialog (simplified - just use first one for now)
	passName := validPassFiles[0]
	if len(validPassFiles) > 1 {
		// TODO: Show selection dialog for multiple passwords
		passName = validPassFiles[0]
	}
	
	// Send password
	go func() {
		if err := device.SendPass(peer.ID, passName, []byte(wgt.loadedKeyPassword)); err != nil {
			dialog.ShowError(err, wgt.window)
			debugLog := GetDebugLog()
			debugLog.AddError(err)
		} else {
			wgt.transferHistory = append(wgt.transferHistory, fmt.Sprintf("Pass: %s -> %s", passName, peer.Name))
			debugLog := GetDebugLog()
			debugLog.Add(fmt.Sprintf("Password sent successfully: %s to %s", passName, peer.Name))
		}
	}()
}

// send2FAToPeer sends a 2FA entry to the selected peer
func (wgt *WireguardTab) send2FAToPeer() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		dialog.ShowInformation("Error", "Please select a peer", wgt.window)
		return
	}
	
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return
		}
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a WireGuard config", wgt.window)
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		dialog.ShowInformation("Error", "WireGuard config is not connected", wgt.window)
		return
	}
	
	// List 2FA files
	twoFAFiles, err := storage.List2FAFiles()
	if err != nil {
		dialog.ShowError(err, wgt.window)
		return
	}
	
	// Filter valid 2FA files
	valid2FAFiles := []string{}
	for _, twoFAFile := range twoFAFiles {
		_, err := storage.Load2FA(twoFAFile, []byte(wgt.loadedKeyPassword))
		if err == nil {
			valid2FAFiles = append(valid2FAFiles, strings.TrimSuffix(twoFAFile, ".gxp"))
		}
	}
	
	if len(valid2FAFiles) == 0 {
		dialog.ShowInformation("Error", "No 2FA entries available", wgt.window)
		return
	}
	
	// Show selection dialog (simplified - just use first one for now)
	twoFAName := valid2FAFiles[0]
	if len(valid2FAFiles) > 1 {
		// TODO: Show selection dialog for multiple 2FA entries
		twoFAName = valid2FAFiles[0]
	}
	
	// Send 2FA
	go func() {
		if err := device.Send2FA(peer.ID, twoFAName, []byte(wgt.loadedKeyPassword)); err != nil {
			dialog.ShowError(err, wgt.window)
			debugLog := GetDebugLog()
			debugLog.AddError(err)
		} else {
			wgt.transferHistory = append(wgt.transferHistory, fmt.Sprintf("2FA: %s -> %s", twoFAName, peer.Name))
			debugLog := GetDebugLog()
			debugLog.Add(fmt.Sprintf("2FA sent successfully: %s to %s", twoFAName, peer.Name))
		}
	}()
}

// formatBytes formats bytes as human-readable string
func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// syncAll2FAs syncs all 2FAs with the selected peer
func (wgt *WireguardTab) syncAll2FAs() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		dialog.ShowInformation("Error", "Please select a peer", wgt.window)
		return
	}
	
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return
		}
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a WireGuard config", wgt.window)
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		dialog.ShowInformation("Error", "WireGuard config is not connected", wgt.window)
		return
	}
	
	// Check if already synced
	if device.IsSyncedWithPeer(peer.ID) {
		// Unsync
		device.Unsync2FA(peer.ID)
		wgt.sync2FABtn.SetText("Sync All My 2FAs")
		debugLog := GetDebugLog()
		debugLog.Add(fmt.Sprintf("2FA sync stopped with %s", peer.Name))
		wgt.refreshSynced2FASenders()
	} else {
		// Sync all
		go func() {
			if err := device.SendAll2FAEntries(peer.ID, []byte(wgt.loadedKeyPassword)); err != nil {
				dialog.ShowError(err, wgt.window)
				debugLog := GetDebugLog()
				debugLog.AddError(err)
			} else {
				wgt.sync2FABtn.SetText("Unsync All My 2FAs")
				debugLog := GetDebugLog()
				debugLog.Add(fmt.Sprintf("All 2FAs synced with %s", peer.Name))
				wgt.refreshSynced2FASenders()
			}
		}()
	}
}

// syncSelected2FAs syncs selected 2FAs with the selected peer
func (wgt *WireguardTab) syncSelected2FAs() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		dialog.ShowInformation("Error", "Please select a peer", wgt.window)
		return
	}
	
	if wgt.loadedKeyPassword == "" {
		wgt.checkAndPromptForKey()
		if wgt.loadedKeyPassword == "" {
			return
		}
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		dialog.ShowInformation("Error", "Please select a WireGuard config", wgt.window)
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		dialog.ShowInformation("Error", "WireGuard config is not connected", wgt.window)
		return
	}
	
	// List available 2FA entries
	twoFAFiles, err := storage.List2FAFiles()
	if err != nil {
		dialog.ShowError(err, wgt.window)
		return
	}
	
	// Filter valid 2FA files
	valid2FAs := []string{}
	for _, twoFAFile := range twoFAFiles {
		entry, err := storage.Load2FA(twoFAFile, []byte(wgt.loadedKeyPassword))
		if err == nil {
			valid2FAs = append(valid2FAs, entry.Name)
		}
	}
	
	if len(valid2FAs) == 0 {
		dialog.ShowInformation("Error", "No 2FA entries available", wgt.window)
		return
	}
	
	// Show selection dialog (non-blocking)
	wgt.show2FASelectionDialog(valid2FAs, func(selectedEntries []string) {
		if len(selectedEntries) == 0 {
			return // User cancelled or selected nothing
		}
		
		// Sync selected entries
		go func() {
			if err := device.SendSelected2FAEntries(peer.ID, selectedEntries, []byte(wgt.loadedKeyPassword)); err != nil {
				dialog.ShowError(err, wgt.window)
				debugLog := GetDebugLog()
				debugLog.AddError(err)
			} else {
				debugLog := GetDebugLog()
				debugLog.Add(fmt.Sprintf("Selected 2FAs synced with %s: %v", peer.Name, selectedEntries))
				wgt.refreshSynced2FASenders()
			}
		}()
	})
}

// show2FASelectionDialog shows a dialog to select which 2FAs to sync (non-blocking)
func (wgt *WireguardTab) show2FASelectionDialog(entries []string, callback func([]string)) {
	// Create checkboxes for each entry
	checkboxes := make([]*widget.Check, len(entries))
	for i, entry := range entries {
		// Capture the index in closure
		idx := i
		check := widget.NewCheck(entry, func(checked bool) {
			// Checkbox state changed - no action needed here
		})
		checkboxes[idx] = check
	}
	
	// Create dialog content
	content := container.NewVBox()
	for _, check := range checkboxes {
		content.Add(check)
	}
	
	scroll := container.NewScroll(content)
	scroll.SetMinSize(fyne.NewSize(300, 200))
	
	// Create dialog with callback (non-blocking)
	d := dialog.NewCustomConfirm("Select 2FAs to Sync", "Sync", "Cancel", scroll, func(accepted bool) {
		if accepted {
			var selectedList []string
			for i, check := range checkboxes {
				if check.Checked {
					selectedList = append(selectedList, entries[i])
				}
			}
			callback(selectedList)
		} else {
			callback(nil)
		}
	}, wgt.window)
	
	d.Resize(fyne.NewSize(350, 300))
	d.Show()
}

// refreshSynced2FASenders refreshes the list of senders with synced 2FA
func (wgt *WireguardTab) refreshSynced2FASenders() {
	senders, err := storage.ListAllSynced2FASenders()
	if err != nil {
		return
	}
	
	wgt.synced2FASenders = senders
	if wgt.synced2FASenderList != nil {
		wgt.synced2FASenderList.Refresh()
	}
	
	// Refresh synced 2FA list if a sender is selected
	if wgt.selectedSenderIndex >= 0 {
		wgt.refreshSynced2FAList()
	}
}

// refreshSynced2FAList refreshes the list of synced 2FA entries for the selected sender
func (wgt *WireguardTab) refreshSynced2FAList() {
	if wgt.selectedSenderIndex < 0 || wgt.selectedSenderIndex >= len(wgt.synced2FASenders) {
		wgt.synced2FAEntries = []*Synced2FAEntryDisplay{}
		if wgt.synced2FAList != nil {
			wgt.synced2FAList.Refresh()
		}
		return
	}
	
	senderKeyFile := wgt.synced2FASenders[wgt.selectedSenderIndex]
	
	files, err := storage.ListSynced2FAFiles(senderKeyFile)
	if err != nil {
		return
	}
	
	wgt.synced2FAEntries = []*Synced2FAEntryDisplay{}
	for _, filename := range files {
		entry, err := storage.LoadSynced2FA(senderKeyFile, filename)
		if err != nil {
			continue
		}
		
		// Generate initial code
		code, err := totp.GenerateCode(entry.Secret, time.Now())
		if err != nil {
			continue
		}
		
		// Calculate time remaining
		now := time.Now().Unix()
		period := int64(30)
		timeStep := now / period
		nextStep := (timeStep + 1) * period
		timeLeft := int(nextStep - now)
		
		wgt.synced2FAEntries = append(wgt.synced2FAEntries, &Synced2FAEntryDisplay{
			SenderKeyFile: senderKeyFile,
			Name:          entry.Name,
			Issuer:        entry.Issuer,
			Code:          code,
			TimeLeft:      timeLeft,
			Secret:        entry.Secret,
			lastTimeStep:  timeStep,
		})
	}
	
	if wgt.synced2FAList != nil {
		wgt.synced2FAList.Refresh()
	}
	
	// Start update timer for synced 2FA codes
	wgt.startSynced2FAUpdateTimer()
}

// startSynced2FAUpdateTimer starts a timer to update synced 2FA codes
func (wgt *WireguardTab) startSynced2FAUpdateTimer() {
	// Update codes every second (similar to local 2FA tab)
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		
		for range ticker.C {
			now := time.Now().Unix()
			period := int64(30)
			timeStep := now / period
			nextStep := (timeStep + 1) * period
			timeLeft := int(nextStep - now)
			
			updated := false
			for _, entry := range wgt.synced2FAEntries {
				currentTimeStep := now / period
				if entry.lastTimeStep != currentTimeStep || entry.Code == "" || entry.Code == "ERROR" {
					code, err := totp.GenerateCode(entry.Secret, time.Now())
					if err != nil {
						entry.Code = "ERROR"
						entry.TimeLeft = 0
						entry.lastTimeStep = 0
						continue
					}
					entry.Code = code
					entry.lastTimeStep = currentTimeStep
					updated = true
				}
				entry.TimeLeft = timeLeft
			}
			
			if updated && wgt.synced2FAList != nil {
				wgt.synced2FAList.Refresh()
			}
		}
	}()
}

// copySynced2FACode copies a synced 2FA code to clipboard
func (wgt *WireguardTab) copySynced2FACode(id widget.ListItemID) {
	if id >= widget.ListItemID(len(wgt.synced2FAEntries)) {
		return
	}
	
	entry := wgt.synced2FAEntries[id]
	
	// Copy to clipboard (using fyne's clipboard)
	clipboard := wgt.window.Clipboard()
	clipboard.SetContent(entry.Code)
	
	debugLog := GetDebugLog()
	debugLog.Add(fmt.Sprintf("Copied 2FA code for %s from %s", entry.Name, entry.SenderKeyFile))
}

// unsync2FAEntry unsyncs a specific 2FA entry for both host and recipient
func (wgt *WireguardTab) unsync2FAEntry(id widget.ListItemID) {
	if id >= widget.ListItemID(len(wgt.synced2FAEntries)) {
		return
	}
	
	entry := wgt.synced2FAEntries[id]
	
	// Find the peer that sent this 2FA entry
	var peerID peer.ID
	var device *wgmanager.WireguardDevice
	var peerName string
	
	if wgt.deviceManager == nil {
		return
	}
	
	// Search through all devices and peers to find the sender
	devices := wgt.deviceManager.GetAllDevices()
	for _, dev := range devices {
		peers := dev.GetAllPeers()
		for _, peer := range peers {
			if peer.Name == entry.SenderKeyFile {
				peerID = peer.ID
				device = dev
				peerName = peer.Name
				break
			}
		}
		if peerID != "" {
			break
		}
	}
	
	debugLog := GetDebugLog()
	
	if device == nil || peerID == "" {
		// Peer not found, but still unsync locally
		debugLog.Add(fmt.Sprintf("Unsyncing 2FA entry '%s' from %s (peer not found, local only)", entry.Name, entry.SenderKeyFile))
	} else {
		// Unsync on our side
		device.Unsync2FAEntry(peerID, entry.Name)
		debugLog.Add(fmt.Sprintf("Unsynced 2FA entry '%s' with %s (local sync state removed)", entry.Name, peerName))
		
		// Send unsync notification to peer
		go func() {
			// Create unsync update
			twoFAEntry := &storage.TwoFAEntry{
				Name:   entry.Name,
				Secret: entry.Secret,
				Issuer: entry.Issuer,
			}
			
			if err := device.Send2FAUpdate(peerID, twoFAEntry, "unsync"); err != nil {
				debugLog := GetDebugLog()
				debugLog.AddError(fmt.Errorf("Failed to send unsync notification for %s to %s: %w", entry.Name, peerName, err))
			} else {
				debugLog := GetDebugLog()
				debugLog.Add(fmt.Sprintf("Unsync notification sent to %s for 2FA entry '%s'", peerName, entry.Name))
			}
		}()
	}
	
	// Remove from local storage
	syncedDir, err := storage.GetP2PSynced2FADir(entry.SenderKeyFile)
	if err == nil {
		filename := storage.SanitizeFilename(entry.Name) + ".json"
		filePath := filepath.Join(syncedDir, filename)
		if err := os.Remove(filePath); err == nil {
			debugLog.Add(fmt.Sprintf("Removed synced 2FA entry '%s' from local storage", entry.Name))
		}
	}
	
	// Refresh the list
	wgt.refreshSynced2FAList()
}

// updateSyncButtonText updates the sync button text based on sync state
func (wgt *WireguardTab) updateSyncButtonText() {
	if wgt.selectedPeerIndex < 0 || wgt.selectedPeerIndex >= len(wgt.peers) {
		wgt.sync2FABtn.Hide()
		return
	}
	
	peer := wgt.peers[wgt.selectedPeerIndex]
	
	// Get device for this peer
	if wgt.selectedIndex < 0 || wgt.selectedIndex >= len(wgt.configs) {
		wgt.sync2FABtn.Hide()
		return
	}
	
	filename := wgt.configs[wgt.selectedIndex]
	configName := strings.TrimSuffix(filename, ".gxp")
	
	device, exists := wgt.deviceManager.GetDevice(configName)
	if !exists || !device.IsConnected() {
		wgt.sync2FABtn.Hide()
		return
	}
	
	// Check sync state
	if device.IsSyncedWithPeer(peer.ID) {
		wgt.sync2FABtn.SetText("Unsync All My 2FAs")
	} else {
		wgt.sync2FABtn.SetText("Sync All My 2FAs")
	}
	wgt.sync2FABtn.Show()
	
	// Show sync selected button
	wgt.syncSelectedBtn.Show()
}

// setup2FASyncCallbacks sets up callbacks for 2FA sync
func (wgt *WireguardTab) setup2FASyncCallbacks() {
	if wgt.deviceManager == nil {
		return
	}
	
	devices := wgt.deviceManager.GetAllDevices()
	for _, device := range devices {
		// Set 2FA sync request callback
		device.SetTwoFASyncCallback(func(peerID peer.ID, request wgmanager.TwoFASyncRequest) (bool, error) {
			return wgt.handle2FASyncRequest(peerID, request)
		})
		
		// Set 2FA sync update callback
		device.SetTwoFASyncUpdateCallback(func(peerID peer.ID, entry wgmanager.TwoFAEntryUpdate) {
			wgt.handle2FASyncUpdate(peerID, entry)
		})
	}
}

// handle2FASyncRequest shows a dialog to accept/decline 2FA sync
func (wgt *WireguardTab) handle2FASyncRequest(peerID peer.ID, request wgmanager.TwoFASyncRequest) (bool, error) {
	// Get peer info
	var peerName string
	if wgt.deviceManager != nil {
		devices := wgt.deviceManager.GetAllDevices()
		for _, device := range devices {
			peers := device.GetAllPeers()
			for _, peer := range peers {
				if peer.ID == peerID {
					peerName = peer.Name
					break
				}
			}
		}
	}
	
	if peerName == "" {
		peerName = peerID.String()[:16]
	}
	
	// Create dialog content
	message := fmt.Sprintf("2FA Sync Request from %s\n\n", peerName)
	message += fmt.Sprintf("Sender: %s\n", request.SenderName)
	message += fmt.Sprintf("WireGuard IP: %s\n", request.WireguardIP)
	message += fmt.Sprintf("Latency: %v\n", request.Latency)
	message += "\nThis will sync all 2FA entries and keep them updated."
	
	// Use channel to get result from dialog
	resultChan := make(chan bool, 1)
	
	// Show dialog (non-blocking, uses callback)
	dialog.ShowConfirm("2FA Sync Request", message, func(accept bool) {
		resultChan <- accept
	}, wgt.window)
	
	// Wait for user response (with timeout)
	select {
	case accepted := <-resultChan:
		return accepted, nil
	case <-time.After(30 * time.Second):
		// Timeout - reject sync
		return false, fmt.Errorf("sync request timeout")
	}
}

// handle2FASyncUpdate handles 2FA sync updates
func (wgt *WireguardTab) handle2FASyncUpdate(peerID peer.ID, entry wgmanager.TwoFAEntryUpdate) {
	debugLog := GetDebugLog()
	
	if entry.Action == "error" {
		debugLog.AddError(fmt.Errorf("2FA sync error for %s", entry.Name))
		return
	}
	
	if entry.Action == "auto_unsync" {
		// Get peer name for logging
		var peerName string
		if wgt.deviceManager != nil {
			devices := wgt.deviceManager.GetAllDevices()
			for _, device := range devices {
				peers := device.GetAllPeers()
				for _, peer := range peers {
					if peer.ID == peerID {
						peerName = peer.Name
						break
					}
				}
			}
		}
		if peerName == "" {
			peerName = peerID.String()[:16]
		}
		debugLog.Add(fmt.Sprintf("Auto-unsynced 2FA entry '%s' with %s after 3 sync failures", entry.Name, peerName))
		return
	}
	
	if entry.Action == "unsync" {
		// Get peer name for logging
		var peerName string
		if wgt.deviceManager != nil {
			devices := wgt.deviceManager.GetAllDevices()
			for _, device := range devices {
				peers := device.GetAllPeers()
				for _, peer := range peers {
					if peer.ID == peerID {
						peerName = peer.Name
						break
					}
				}
			}
		}
		if peerName == "" {
			peerName = peerID.String()[:16]
		}
		debugLog.Add(fmt.Sprintf("2FA entry '%s' unsynced by %s (recipient notification)", entry.Name, peerName))
		// Refresh synced 2FA list
		wgt.refreshSynced2FASenders()
		if wgt.selectedSenderIndex >= 0 {
			wgt.refreshSynced2FAList()
		}
		return
	}
	
	debugLog.Add(fmt.Sprintf("2FA sync update: %s %s", entry.Action, entry.Name))
	
	// Refresh synced 2FA list
	wgt.refreshSynced2FASenders()
	if wgt.selectedSenderIndex >= 0 {
		wgt.refreshSynced2FAList()
	}
}

// checkSynced2FANotification checks for synced 2FAs and shows notification
func (wgt *WireguardTab) checkSynced2FANotification() {
	senders, err := storage.ListAllSynced2FASenders()
	if err != nil || len(senders) == 0 {
		return
	}
	
	// Show notification
	message := fmt.Sprintf("You have synced 2FAs with %d sender(s):\n", len(senders))
	for _, sender := range senders {
		message += fmt.Sprintf("- %s\n", sender)
	}
	message += "\nYou can view and manage them in the Synced 2FA section."
	
	dialog.ShowInformation("Synced 2FAs Active", message, wgt.window)
}
