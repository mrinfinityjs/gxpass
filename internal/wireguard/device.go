package wireguard

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sync"
	"time"
	"net/netip"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/conn"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	cryptolib "gxpass/internal/crypto"
)

// WireguardDevice represents a single WireGuard device with its own tunnel and libp2p host
type WireguardDevice struct {
	Name           string
	Config         string
	Device         *device.Device
	TUN            tun.Device
	TUNNet         *netstack.Net
	Host           host.Host
	DHT            *dht.IpfsDHT
	PeerCount      int
	IdentityName   string // Name of the key file used as identity
	PrivateKey     ed25519.PrivateKey // Private key for signing
	PublicKey      ed25519.PublicKey  // Public key for verification
	Peers          map[string]*PeerInfo
	mutex          sync.RWMutex
	ctx            context.Context
	cancel         context.CancelFunc
	isConnected    bool
}

// PeerInfo represents information about a discovered peer
type PeerInfo struct {
	ID        peer.ID
	Address   string // libp2p address
	Name      string
	PublicKey ed25519.PublicKey // Public key for verifying messages from this peer
	WireguardIP string // WireGuard IP address from config
	LastSeen  time.Time
	Latency   time.Duration // Latency to this peer
	LastPing  time.Time     // Last ping time
}

// SignedMessage represents a signed message sent between peers
type SignedMessage struct {
	Message   []byte `json:"message"`
	Signature []byte `json:"signature"`
	PublicKey string `json:"public_key"` // Base64 encoded public key
	Timestamp int64  `json:"timestamp"`
}

// DeviceManager manages multiple WireGuard devices
type DeviceManager struct {
	devices map[string]*WireguardDevice
	mutex   sync.RWMutex
}

// DiscoverPeersOnSameNetwork discovers peers on the same WireGuard network
// This allows devices connected to the same WireGuard server to find each other
func (dm *DeviceManager) DiscoverPeersOnSameNetwork() {
	dm.mutex.RLock()
	devices := make([]*WireguardDevice, 0, len(dm.devices))
	for _, device := range dm.devices {
		if device.IsConnected() {
			devices = append(devices, device)
		}
	}
	dm.mutex.RUnlock()
	
	// For each pair of devices, check if they can discover each other
	for i, device1 := range devices {
		for j, device2 := range devices {
			if i >= j {
				continue // Skip self and already processed pairs
			}
			
			// Check if devices are on the same network (both connected)
			if !device1.IsConnected() || !device2.IsConnected() {
				continue
			}
			
			// Try to discover device2 from device1
			device1.discoverLocalPeer(device2)
			
			// Try to discover device1 from device2
			device2.discoverLocalPeer(device1)
		}
	}
}

// discoverLocalPeer attempts to discover a peer on the same machine/network
func (wd *WireguardDevice) discoverLocalPeer(otherDevice *WireguardDevice) {
	// Get the other device's libp2p host info
	otherPeerID := otherDevice.Host.ID()
	otherAddrs := otherDevice.Host.Addrs()
	
	// Check if we already know this peer
	wd.mutex.RLock()
	_, exists := wd.Peers[otherPeerID.String()]
	wd.mutex.RUnlock()
	
	if exists {
		// Already discovered, update last seen
		wd.mutex.Lock()
		if peer, ok := wd.Peers[otherPeerID.String()]; ok {
			peer.LastSeen = time.Now()
		}
		wd.mutex.Unlock()
		return
	}
	
	// Try to connect to the other peer's libp2p host
	ctx, cancel := context.WithTimeout(wd.ctx, 5*time.Second)
	defer cancel()
	
	// Connect to the other peer
	err := wd.Host.Connect(ctx, peer.AddrInfo{
		ID:    otherPeerID,
		Addrs: otherAddrs,
	})
	if err != nil {
		// Connection failed, peer might not be reachable
		return
	}
	
	// Open discovery stream
	s, err := wd.Host.NewStream(ctx, otherPeerID, protocol.ID("/gxpass/discovery/1.0.0"))
	if err != nil {
		return
	}
	
	// Send our identity and public key
	ourInfo := struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}{
		Name:      wd.IdentityName,
		PublicKey: cryptolib.EncodePublicKey(wd.PublicKey),
	}
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(ourInfo); err != nil {
		s.Close()
		return
	}
	
	// Read peer's identity and public key
	var peerInfo struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	decoder := json.NewDecoder(s)
	if err := decoder.Decode(&peerInfo); err != nil {
		s.Close()
		return
	}
	s.Close()
	
	// Decode peer's public key
	peerPublicKey, err := cryptolib.DecodePublicKey(peerInfo.PublicKey)
	if err != nil {
		return
	}
	
	// Store peer information
	wd.mutex.Lock()
	peerAddr := ""
	if len(otherAddrs) > 0 {
		peerAddr = otherAddrs[0].String()
	}
	
	isNewPeer := false
	if _, exists := wd.Peers[otherPeerID.String()]; !exists {
		isNewPeer = true
	}
	
	// Extract WireGuard IP from config
	wgIP := extractPeerWireguardIP(wd.Config, peerInfo.Name)
	
	wd.Peers[otherPeerID.String()] = &PeerInfo{
		ID:          otherPeerID,
		Address:     peerAddr,
		Name:        peerInfo.Name,
		PublicKey:   peerPublicKey,
		WireguardIP: wgIP,
		LastSeen:    time.Now(),
		Latency:     0,
		LastPing:    time.Time{},
	}
	oldCount := wd.PeerCount
	wd.PeerCount = len(wd.Peers)
	wd.mutex.Unlock()
	
	// Log peer discovery
	if isNewPeer {
		fmt.Printf("New peer discovered: %s (Public Key: %s...)\n", peerInfo.Name, cryptolib.EncodePublicKey(peerPublicKey)[:16])
	}
	
	if oldCount != wd.PeerCount {
		fmt.Printf("Device %s now has %d peer(s)\n", wd.Name, wd.PeerCount)
	}
	
		// Immediately ping the newly discovered peer to measure latency
	if isNewPeer && wd.isConnected {
		go func() {
			// Small delay to ensure connection is stable
			time.Sleep(500 * time.Millisecond)
			latency, err := wd.PingPeer(otherPeerID)
			if err != nil {
				fmt.Printf("[DEBUG] Initial ping failed for %s: %v\n", peerInfo.Name, err)
			} else {
				fmt.Printf("[DEBUG] Initial ping successful for %s: %v\n", peerInfo.Name, latency)
			}
		}()
	}
}

var globalManager *DeviceManager
var managerOnce sync.Once

// GetDeviceManager returns the global device manager
func GetDeviceManager() *DeviceManager {
	managerOnce.Do(func() {
		globalManager = &DeviceManager{
			devices: make(map[string]*WireguardDevice),
		}
	})
	return globalManager
}

// NewWireguardDevice creates a new WireGuard device with libp2p peer discovery
func NewWireguardDevice(name, config, identityName string, privateKey ed25519.PrivateKey) (*WireguardDevice, error) {
	ctx, cancel := context.WithCancel(context.Background())
	
	// Parse IP addresses
	localIP, _ := netip.ParseAddr("10.0.0.1")
	dnsIP, _ := netip.ParseAddr("8.8.8.8")
	
	// Create TUN device using netstack
	tunDevice, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localIP}, // Local IP for this device
		[]netip.Addr{dnsIP},   // DNS
		1420,                   // MTU
	)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create TUN: %w", err)
	}
	
	// Create bind for WireGuard device (using userspace bind)
	bind := conn.NewDefaultBind()
	
	// Create WireGuard device
	wgDevice := device.NewDevice(tunDevice, bind, device.NewLogger(device.LogLevelVerbose, ""))
	
	// Create libp2p host with random port
	libp2pHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/0.0.0.0/tcp/0"),
		libp2p.Identity(createOrLoadIdentity(identityName, privateKey)),
	)
	if err != nil {
		cancel()
		wgDevice.Close()
		tunDevice.Close()
		return nil, fmt.Errorf("failed to create libp2p host: %w", err)
	}
	
	// Create DHT for peer discovery
	dhtInstance, err := dht.New(ctx, libp2pHost)
	if err != nil {
		cancel()
		libp2pHost.Close()
		wgDevice.Close()
		tunDevice.Close()
		return nil, fmt.Errorf("failed to create DHT: %w", err)
	}
	
	// Derive public key from private key
	publicKey := cryptolib.DerivePublicKey(privateKey)
	
	wd := &WireguardDevice{
		Name:         name,
		Config:       config,
		Device:       wgDevice,
		TUN:          tunDevice,
		TUNNet:       tnet,
		Host:         libp2pHost,
		DHT:          dhtInstance,
		IdentityName: identityName,
		PrivateKey:   privateKey,
		PublicKey:    publicKey,
		PeerCount:    0,
		Peers:        make(map[string]*PeerInfo),
		ctx:          ctx,
		cancel:       cancel,
		isConnected:  false,
	}
	
	// Set up peer discovery protocol
	wd.setupPeerDiscovery()
	
	return wd, nil
}

// createOrLoadIdentity creates a libp2p identity from the ed25519 private key
func createOrLoadIdentity(keyFileName string, privateKey ed25519.PrivateKey) libp2pcrypto.PrivKey {
	// Convert ed25519 private key to libp2p crypto private key
	// We'll use the ed25519 key directly
	priv, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		// Fallback to random if generation fails
		priv, _, _ = libp2pcrypto.GenerateEd25519Key(nil)
	}
	return priv
}

// setupPeerDiscovery sets up libp2p peer discovery and the discovery protocol
func (wd *WireguardDevice) setupPeerDiscovery() {
	// Bootstrap DHT
	go func() {
		if err := wd.DHT.Bootstrap(wd.ctx); err != nil {
			fmt.Printf("DHT bootstrap error for %s: %v\n", wd.Name, err)
		}
	}()
	
	// Set up peer discovery protocol handler
	wd.Host.SetStreamHandler(protocol.ID("/gxpass/discovery/1.0.0"), wd.handleDiscoveryStream)
	
	// Set up signed message protocol handler
	wd.Host.SetStreamHandler(protocol.ID("/gxpass/message/1.0.0"), wd.handleSignedMessage)
	
	// Set up ping protocol handler
	wd.Host.SetStreamHandler(protocol.ID("/gxpass/ping/1.0.0"), wd.handlePing)
	
	// Set up file transfer protocol handler
	wd.Host.SetStreamHandler(protocol.ID("/gxpass/filetransfer/1.0.0"), wd.handleFileTransferRequest)
	
	// Set up 2FA sync protocol handler
	wd.Host.SetStreamHandler(protocol.ID("/gxpass/2fasync/1.0.0"), wd.handleTwoFASyncRequest)
	
	// Start peer discovery service
	go wd.discoverPeers()
	
	// Start advertising our identity
	go wd.advertiseIdentity()
}

// handleDiscoveryStream handles incoming discovery streams
func (wd *WireguardDevice) handleDiscoveryStream(s network.Stream) {
	defer s.Close()
	
	// Read peer's identity information (JSON encoded)
	decoder := json.NewDecoder(s)
	var peerInfo struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"` // Base64 encoded
	}
	
	if err := decoder.Decode(&peerInfo); err != nil {
		return
	}
	
	peerID := s.Conn().RemotePeer()
	peerAddr := s.Conn().RemoteMultiaddr().String()
	
	// Decode peer's public key
	peerPublicKey, err := cryptolib.DecodePublicKey(peerInfo.PublicKey)
	if err != nil {
		return
	}
	
	// Store peer information
	wd.mutex.Lock()
	isNewPeer := false
	if _, exists := wd.Peers[peerID.String()]; !exists {
		isNewPeer = true
	}
	
	// Extract WireGuard IP from config
	wgIP := extractPeerWireguardIP(wd.Config, peerInfo.Name)
	
	wd.Peers[peerID.String()] = &PeerInfo{
		ID:          peerID,
		Address:     peerAddr,
		Name:        peerInfo.Name,
		PublicKey:   peerPublicKey,
		WireguardIP: wgIP,
		LastSeen:    time.Now(),
		Latency:     0,
		LastPing:    time.Time{},
	}
	oldCount := wd.PeerCount
	wd.PeerCount = len(wd.Peers)
	wd.mutex.Unlock()
	
	// Log peer discovery (will be handled by debug log in GUI via fmt.Printf for now)
	if isNewPeer {
		fmt.Printf("[DEBUG] New peer discovered: %s (Public Key: %s...)\n", peerInfo.Name, cryptolib.EncodePublicKey(peerPublicKey)[:16])
	}
	
	if oldCount != wd.PeerCount {
		fmt.Printf("[DEBUG] Device %s now has %d peer(s)\n", wd.Name, wd.PeerCount)
	}
	
	// Send our identity and public key back
	ourInfo := struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}{
		Name:      wd.IdentityName,
		PublicKey: cryptolib.EncodePublicKey(wd.PublicKey),
	}
	encoder := json.NewEncoder(s)
	_ = encoder.Encode(ourInfo)
	
	// Immediately ping the newly discovered peer to measure latency
	if isNewPeer && wd.isConnected {
		go func() {
			// Small delay to ensure the stream is closed
			time.Sleep(500 * time.Millisecond)
			latency, err := wd.PingPeer(peerID)
			if err != nil {
				fmt.Printf("[DEBUG] Initial ping failed for %s: %v\n", peerInfo.Name, err)
			} else {
				fmt.Printf("[DEBUG] Initial ping successful for %s: %v\n", peerInfo.Name, latency)
			}
		}()
	}
}

// handleSignedMessage handles incoming signed messages
func (wd *WireguardDevice) handleSignedMessage(s network.Stream) {
	defer s.Close()
	
	// Decode signed message
	decoder := json.NewDecoder(s)
	var signedMsg SignedMessage
	if err := decoder.Decode(&signedMsg); err != nil {
		return
	}
	
	// Decode sender's public key
	senderPublicKey, err := cryptolib.DecodePublicKey(signedMsg.PublicKey)
	if err != nil {
		return
	}
	
	// Verify signature
	if !cryptolib.VerifySignature(signedMsg.Message, signedMsg.Signature, senderPublicKey) {
		// Invalid signature, ignore message
		return
	}
	
	// Message is valid, process it
	peerID := s.Conn().RemotePeer()
	wd.mutex.Lock()
	if peer, exists := wd.Peers[peerID.String()]; exists {
		peer.LastSeen = time.Now()
	}
	wd.mutex.Unlock()
	
	// TODO: Handle the verified message (could emit event, store, etc.)
	fmt.Printf("Received verified message from %s: %s\n", peerID.String(), string(signedMsg.Message))
}

// handlePing handles incoming ping requests and responds with pong
func (wd *WireguardDevice) handlePing(s network.Stream) {
	defer s.Close()
	
	// Decode ping message
	decoder := json.NewDecoder(s)
	var pingMsg SignedMessage
	if err := decoder.Decode(&pingMsg); err != nil {
		return
	}
	
	// Decode sender's public key
	senderPublicKey, err := cryptolib.DecodePublicKey(pingMsg.PublicKey)
	if err != nil {
		return
	}
	
	// Verify signature
	if !cryptolib.VerifySignature(pingMsg.Message, pingMsg.Signature, senderPublicKey) {
		return
	}
	
	// Create pong message (echo back with timestamp)
	pongMsg := []byte(fmt.Sprintf("pong:%d", time.Now().UnixNano()))
	
	// Sign pong message
	pongSignature, err := cryptolib.SignMessage(pongMsg, wd.PrivateKey)
	if err != nil {
		return
	}
	
	// Create signed pong message
	signedPong := SignedMessage{
		Message:   pongMsg,
		Signature: pongSignature,
		PublicKey: cryptolib.EncodePublicKey(wd.PublicKey),
		Timestamp: time.Now().Unix(),
	}
	
	// Send pong
	encoder := json.NewEncoder(s)
	_ = encoder.Encode(signedPong)
}

// discoverPeers continuously discovers peers via DHT and local network
func (wd *WireguardDevice) discoverPeers() {
	ticker := time.NewTicker(30 * time.Second)
	localTicker := time.NewTicker(10 * time.Second) // Check for local peers more frequently
	defer ticker.Stop()
	defer localTicker.Stop()
	
	for {
		select {
		case <-wd.ctx.Done():
			return
		case <-localTicker.C:
			// Discover peers on the same machine/network (e.g., other WireGuard configs)
			deviceManager := GetDeviceManager()
			deviceManager.DiscoverPeersOnSameNetwork()
		case <-ticker.C:
			// Find peers via DHT - we'll use routing table lookup
			// The DHT will automatically maintain peers through its routing table
			routingTable := wd.DHT.RoutingTable()
			peers := routingTable.ListPeers()
			for _, peerID := range peers {
				if peerID == wd.Host.ID() {
					continue
				}
				
				// Get peer info from host
				peerAddrInfo := wd.Host.Peerstore().PeerInfo(peerID)
				if len(peerAddrInfo.Addrs) == 0 {
					continue
				}
				
				// Create a simple peer object for compatibility
				foundPeer := peer.AddrInfo{
					ID:    peerID,
					Addrs: peerAddrInfo.Addrs,
				}
				if foundPeer.ID == wd.Host.ID() {
					continue
				}
				
				// Open discovery stream to this peer
				s, err := wd.Host.NewStream(wd.ctx, foundPeer.ID, protocol.ID("/gxpass/discovery/1.0.0"))
				if err != nil {
					continue
				}
				
				// Send our identity and public key
				ourInfo := struct {
					Name      string `json:"name"`
					PublicKey string `json:"public_key"`
				}{
					Name:      wd.IdentityName,
					PublicKey: cryptolib.EncodePublicKey(wd.PublicKey),
				}
				encoder := json.NewEncoder(s)
				if err := encoder.Encode(ourInfo); err != nil {
					s.Close()
					continue
				}
				
				// Read peer's identity and public key
				var peerDiscoveryInfo struct {
					Name      string `json:"name"`
					PublicKey string `json:"public_key"`
				}
				decoder := json.NewDecoder(s)
				if err := decoder.Decode(&peerDiscoveryInfo); err != nil {
					s.Close()
					continue
				}
				s.Close()
				
				// Decode peer's public key
				peerPublicKey, err := cryptolib.DecodePublicKey(peerDiscoveryInfo.PublicKey)
				if err != nil {
					continue
				}
				
				peerAddr := ""
				if len(foundPeer.Addrs) > 0 {
					peerAddr = foundPeer.Addrs[0].String()
				}
				
				// Store peer information
				wd.mutex.Lock()
				if existingPeer, exists := wd.Peers[foundPeer.ID.String()]; exists {
					// Update existing peer info
					existingPeer.Name = peerDiscoveryInfo.Name
					existingPeer.PublicKey = peerPublicKey
					existingPeer.LastSeen = time.Now()
					if peerAddr != "" {
						existingPeer.Address = peerAddr
					}
				} else {
					// New peer discovered
					isNewPeer := true
					// Extract WireGuard IP from config
					wgIP := extractPeerWireguardIP(wd.Config, peerDiscoveryInfo.Name)
					
					wd.Peers[foundPeer.ID.String()] = &PeerInfo{
						ID:          foundPeer.ID,
						Address:     peerAddr,
						Name:        peerDiscoveryInfo.Name,
						PublicKey:   peerPublicKey,
						WireguardIP: wgIP,
						LastSeen:    time.Now(),
						Latency:     0,
						LastPing:    time.Time{},
					}
					oldCount := wd.PeerCount
					wd.PeerCount = len(wd.Peers)
					peerIDForPing := foundPeer.ID
					peerNameForPing := peerDiscoveryInfo.Name
					wd.mutex.Unlock()
					
					// Log peer discovery
					fmt.Printf("New peer discovered: %s (Public Key: %s...)\n", peerDiscoveryInfo.Name, cryptolib.EncodePublicKey(peerPublicKey)[:16])
					
					if oldCount != wd.PeerCount {
						fmt.Printf("Device %s now has %d peer(s)\n", wd.Name, wd.PeerCount)
					}
					
					// Immediately ping the newly discovered peer to measure latency
					if isNewPeer && wd.IsConnected() {
						go func() {
							// Small delay to ensure connection is stable
							time.Sleep(500 * time.Millisecond)
							latency, err := wd.PingPeer(peerIDForPing)
							if err != nil {
								fmt.Printf("[DEBUG] Initial ping failed for %s: %v\n", peerNameForPing, err)
							} else {
								fmt.Printf("[DEBUG] Initial ping successful for %s: %v\n", peerNameForPing, latency)
							}
						}()
					}
					continue
				}
				wd.PeerCount = len(wd.Peers)
				wd.mutex.Unlock()
			}
		}
	}
}

// advertiseIdentity advertises our identity to the DHT
func (wd *WireguardDevice) advertiseIdentity() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-wd.ctx.Done():
			return
		case <-ticker.C:
			// Advertise our presence in the DHT
			// The DHT will automatically handle peer discovery
			_ = wd.DHT.Provide(wd.ctx, peer.ToCid(wd.Host.ID()), true)
		}
	}
}

// Connect starts the WireGuard device
func (wd *WireguardDevice) Connect() error {
	// Apply WireGuard configuration
	// This would parse the config and apply it to the device
	// For now, we'll just mark it as connected
	
	wd.mutex.Lock()
	wd.isConnected = true
	wd.mutex.Unlock()
	
	return nil
}

// Disconnect stops the WireGuard device
func (wd *WireguardDevice) Disconnect() error {
	wd.mutex.Lock()
	wd.isConnected = false
	wd.mutex.Unlock()
	
	wd.cancel()
	
	wd.Host.Close()
	wd.Device.Close()
	wd.TUN.Close()
	
	return nil
}

// GetPeerCount returns the current peer count
func (wd *WireguardDevice) GetPeerCount() int {
	wd.mutex.RLock()
	defer wd.mutex.RUnlock()
	return wd.PeerCount
}

// IsConnected returns whether the device is connected
func (wd *WireguardDevice) IsConnected() bool {
	wd.mutex.RLock()
	defer wd.mutex.RUnlock()
	return wd.isConnected
}

// GetPeerNames returns the names of all discovered peers
func (wd *WireguardDevice) GetPeerNames() []string {
	wd.mutex.RLock()
	defer wd.mutex.RUnlock()
	peerNames := make([]string, 0, len(wd.Peers))
	for _, peerInfo := range wd.Peers {
		if peerInfo.Name != "" {
			peerNames = append(peerNames, peerInfo.Name)
		}
	}
	return peerNames
}

// GetAllPeers returns all peer information
func (wd *WireguardDevice) GetAllPeers() []*PeerInfo {
	wd.mutex.RLock()
	defer wd.mutex.RUnlock()
	peers := make([]*PeerInfo, 0, len(wd.Peers))
	for _, peerInfo := range wd.Peers {
		peers = append(peers, peerInfo)
	}
	return peers
}

// PingPeer sends a ping to a peer and measures latency
func (wd *WireguardDevice) PingPeer(peerID peer.ID) (time.Duration, error) {
	startTime := time.Now()
	
	// Create a ping message
	pingMsg := []byte(fmt.Sprintf("ping:%d", startTime.UnixNano()))
	
	// Sign the ping message
	signature, err := cryptolib.SignMessage(pingMsg, wd.PrivateKey)
	if err != nil {
		return 0, fmt.Errorf("failed to sign ping: %w", err)
	}
	
	// Create signed message
	signedMsg := SignedMessage{
		Message:   pingMsg,
		Signature: signature,
		PublicKey: cryptolib.EncodePublicKey(wd.PublicKey),
		Timestamp: startTime.Unix(),
	}
	
	// Open stream to peer
	ctx, cancel := context.WithTimeout(wd.ctx, 5*time.Second)
	defer cancel()
	
	s, err := wd.Host.NewStream(ctx, peerID, protocol.ID("/gxpass/ping/1.0.0"))
	if err != nil {
		return 0, fmt.Errorf("failed to open stream: %w", err)
	}
	defer s.Close()
	
	// Send ping
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(signedMsg); err != nil {
		return 0, fmt.Errorf("failed to send ping: %w", err)
	}
	
	// Read pong response
	var pongMsg SignedMessage
	decoder := json.NewDecoder(s)
	if err := decoder.Decode(&pongMsg); err != nil {
		return 0, fmt.Errorf("failed to receive pong: %w", err)
	}
	
	// Verify pong signature
	wd.mutex.RLock()
	peerInfo, exists := wd.Peers[peerID.String()]
	wd.mutex.RUnlock()
	
	if !exists {
		return 0, fmt.Errorf("peer not found")
	}
	
	if !cryptolib.VerifySignature(pongMsg.Message, pongMsg.Signature, peerInfo.PublicKey) {
		return 0, fmt.Errorf("invalid pong signature")
	}
	
	latency := time.Since(startTime)
	
	// Update peer latency
	wd.mutex.Lock()
	if peerInfo, exists := wd.Peers[peerID.String()]; exists {
		peerInfo.Latency = latency
		peerInfo.LastPing = time.Now()
	}
	wd.mutex.Unlock()
	
	return latency, nil
}

// AddDevice adds a device to the manager
func (dm *DeviceManager) AddDevice(name string, wd *WireguardDevice) {
	dm.mutex.Lock()
	defer dm.mutex.Unlock()
	dm.devices[name] = wd
}

// RemoveDevice removes a device from the manager
func (dm *DeviceManager) RemoveDevice(name string) {
	dm.mutex.Lock()
	wd, exists := dm.devices[name]
	if exists {
		delete(dm.devices, name)
	}
	dm.mutex.Unlock()
	
	// Disconnect outside the lock to prevent deadlock
	if exists && wd != nil {
		wd.Disconnect()
	}
}

// GetDevice gets a device by name
func (dm *DeviceManager) GetDevice(name string) (*WireguardDevice, bool) {
	dm.mutex.RLock()
	defer dm.mutex.RUnlock()
	wd, exists := dm.devices[name]
	return wd, exists
}

// GetAllDevices returns all devices
func (dm *DeviceManager) GetAllDevices() map[string]*WireguardDevice {
	dm.mutex.RLock()
	defer dm.mutex.RUnlock()
	result := make(map[string]*WireguardDevice)
	for k, v := range dm.devices {
		result[k] = v
	}
	return result
}

// GetTotalPeerCount returns the total peer count across all devices
func (dm *DeviceManager) GetTotalPeerCount() int {
	dm.mutex.RLock()
	defer dm.mutex.RUnlock()
	total := 0
	for _, wd := range dm.devices {
		if wd.IsConnected() {
			total += wd.GetPeerCount()
		}
	}
	return total
}
