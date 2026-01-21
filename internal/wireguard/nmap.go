package wireguard

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// parseWireguardPeerIPs extracts peer IP addresses from a WireGuard config
func parseWireguardPeerIPs(config string) []string {
	var ips []string
	lines := strings.Split(config, "\n")
	
	inPeerSection := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		
		// Check if we're entering a peer section
		if strings.HasPrefix(line, "[Peer]") {
			inPeerSection = true
			continue
		}
		
		// Check if we're leaving peer section
		if strings.HasPrefix(line, "[") && !strings.HasPrefix(line, "[Peer]") {
			inPeerSection = false
			continue
		}
		
		// Look for AllowedIPs in peer section
		if inPeerSection && strings.HasPrefix(line, "AllowedIPs") {
			// Extract IPs from AllowedIPs = x.x.x.x/32, y.y.y.y/24, etc.
			parts := strings.Split(line, "=")
			if len(parts) > 1 {
				ipList := strings.TrimSpace(parts[1])
				// Split by comma and extract IP addresses
				for _, ipEntry := range strings.Split(ipList, ",") {
					ipEntry = strings.TrimSpace(ipEntry)
					// Extract IP address (before /)
					if idx := strings.Index(ipEntry, "/"); idx > 0 {
						ip := ipEntry[:idx]
						// Skip common private network ranges that are likely local
						if !strings.HasPrefix(ip, "10.") && !strings.HasPrefix(ip, "192.168.") && !strings.HasPrefix(ip, "172.") {
							ips = append(ips, ip)
						} else if strings.HasPrefix(ip, "10.") {
							// Include 10.x.x.x addresses as they're WireGuard tunnel IPs
							ips = append(ips, ip)
						}
					} else {
						// No CIDR, just IP
						ip := ipEntry
						if !strings.HasPrefix(ip, "192.168.") && !strings.HasPrefix(ip, "172.") {
							ips = append(ips, ip)
						} else if strings.HasPrefix(ip, "10.") {
							ips = append(ips, ip)
						}
					}
				}
			}
		}
		
		// Also look for Endpoint which might have peer IP
		if inPeerSection && strings.HasPrefix(line, "Endpoint") {
			parts := strings.Split(line, "=")
			if len(parts) > 1 {
				endpoint := strings.TrimSpace(parts[1])
				// Extract IP from endpoint (format: IP:PORT)
				if idx := strings.Index(endpoint, ":"); idx > 0 {
					ip := endpoint[:idx]
					ips = append(ips, ip)
				}
			}
		}
	}
	
	return ips
}

// extractPeerWireguardIP extracts the WireGuard IP for a specific peer by name
func extractPeerWireguardIP(config, peerName string) string {
	// Try to find the peer by matching public key or name
	// For now, we'll look for the first AllowedIPs that matches our criteria
	// This is a simplified approach - in a full implementation, we'd match by public key
	ips := parseWireguardPeerIPs(config)
	if len(ips) > 0 {
		// Return the first IP found
		return ips[0]
	}
	return ""
}

// scanPeerWithNmap runs nmap scan on a peer's WireGuard IP
func scanPeerWithNmap(wgIP string) (string, error) {
	if wgIP == "" {
		return "", fmt.Errorf("no WireGuard IP provided")
	}
	
	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	
	// Run nmap -sT -sV -Pn <IP>
	cmd := exec.CommandContext(ctx, "nmap", "-sT", "-sV", "-Pn", wgIP)
	
	output, err := cmd.CombinedOutput()
	if err != nil {
		return string(output), fmt.Errorf("nmap scan failed: %w", err)
	}
	
	return string(output), nil
}
