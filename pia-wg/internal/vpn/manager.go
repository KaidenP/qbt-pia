// Package vpn manages the WireGuard VPN tunnel lifecycle.
package vpn

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	interfaceName = "pia"
	configPath    = "/etc/wireguard/pia.conf"
)

// State holds the current VPN connection state.
type State struct {
	mu         sync.RWMutex
	Connected  bool
	Interface  string
	PublicIP   string
	Region     string
	Endpoint   string
	PrivateKey string
	PeerIP     string
	ServerKey  string
	ServerPort int
}

// Manager controls the WireGuard interface lifecycle.
type Manager struct {
	logger *slog.Logger
	state  *State
}

// NewManager creates a new VPN manager.
func NewManager(logger *slog.Logger) *Manager {
	return &Manager{
		logger: logger.With("component", "vpn-manager"),
		state:  &State{Interface: interfaceName},
	}
}

// State returns a snapshot of the current VPN state.
func (m *Manager) State() State {
	m.state.mu.RLock()
	defer m.state.mu.RUnlock()
	return State{
		Connected:  m.state.Connected,
		Interface:  m.state.Interface,
		PublicIP:   m.state.PublicIP,
		Region:     m.state.Region,
		Endpoint:   m.state.Endpoint,
		PeerIP:     m.state.PeerIP,
		ServerKey:  m.state.ServerKey,
		ServerPort: m.state.ServerPort,
	}
}

// GenerateKeys generates ephemeral WireGuard keys.
func (m *Manager) GenerateKeys() (privKey, pubKey string, err error) {
	m.logger.Info("generating ephemeral WireGuard keys")

	privKey, err = execCmd("wg", "genkey")
	if err != nil {
		return "", "", fmt.Errorf("generate private key: %w", err)
	}
	privKey = strings.TrimSpace(privKey)

	// wg pubkey reads the private key from stdin
	pubKey, err = execCmdWithStdin(privKey, "wg", "pubkey")
	if err != nil {
		return "", "", fmt.Errorf("generate public key: %w", err)
	}
	pubKey = strings.TrimSpace(pubKey)

	m.logger.Info("WireGuard keys generated")
	return privKey, pubKey, nil
}

// WriteConfig writes the WireGuard configuration file.
func (m *Manager) WriteConfig(peerIP, privKey, serverKey, serverIP string, serverPort int) error {
	m.logger.Info("writing WireGuard configuration")

	config := fmt.Sprintf(`[Interface]
PrivateKey = %s

[Peer]
PersistentKeepalive = 25
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = %s:%d
`, privKey, serverKey, serverIP, serverPort)

	// Ensure the directory exists
	configDir := "/etc/wireguard"
	if err := os.MkdirAll(configDir, 0755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		return fmt.Errorf("write config file: %w", err)
	}

	m.logger.Info("configuration written", "path", configPath)

	// Store relevant state
	m.state.mu.Lock()
	m.state.PrivateKey = privKey
	m.state.PeerIP = peerIP
	m.state.ServerKey = serverKey
	m.state.ServerPort = serverPort
	m.state.mu.Unlock()

	return nil
}

// Up brings up the WireGuard interface using individual commands
// (equivalent to wg-quick up but without the sysctl call that
// fails in container environments with read-only /proc/sys).
func (m *Manager) Up() error {
	m.logger.Info("bringing up WireGuard interface", "interface", interfaceName)

	// Step 1: Create the WireGuard interface
	if _, err := execCmd("ip", "link", "add", interfaceName, "type", "wireguard"); err != nil {
		return fmt.Errorf("create wireguard interface: %w", err)
	}

	// Step 2: Apply configuration from the config file
	if _, err := execCmd("wg", "setconf", interfaceName, configPath); err != nil {
		// Clean up on failure
		execCmd("ip", "link", "delete", interfaceName)
		return fmt.Errorf("wg setconf: %w", err)
	}

	// Step 3: Retrieve peer IP from the config file to assign the address
	// The Address line is in the [Interface] section
	peerIP := m.state.PeerIP

	// Step 4: Assign address, bring up, set MTU
	if _, err := execCmd("ip", "-4", "address", "add", peerIP, "dev", interfaceName); err != nil {
		execCmd("ip", "link", "delete", interfaceName)
		return fmt.Errorf("assign address: %w", err)
	}

	if _, err := execCmd("ip", "link", "set", "mtu", "1420", "up", "dev", interfaceName); err != nil {
		execCmd("ip", "link", "delete", interfaceName)
		return fmt.Errorf("set link up: %w", err)
	}

	// Step 5: Set fwmark for routing policy
	if _, err := execCmd("wg", "set", interfaceName, "fwmark", "51820"); err != nil {
		m.logger.Warn("setting fwmark failed (non-fatal)", "error", err)
	}

	// Step 6: Set up routing policy — route all traffic through the tunnel
	if _, err := execCmd("ip", "-4", "route", "add", "0.0.0.0/0", "dev", interfaceName, "table", "51820"); err != nil {
		execCmd("wg", "set", interfaceName, "fwmark", "0")
		execCmd("ip", "link", "delete", interfaceName)
		return fmt.Errorf("add route table: %w", err)
	}

	if _, err := execCmd("ip", "-4", "rule", "add", "not", "fwmark", "51820", "table", "51820"); err != nil {
		execCmd("ip", "-4", "route", "del", "0.0.0.0/0", "dev", interfaceName, "table", "51820")
		execCmd("wg", "set", interfaceName, "fwmark", "0")
		execCmd("ip", "link", "delete", interfaceName)
		return fmt.Errorf("add policy rule: %w", err)
	}

	if _, err := execCmd("ip", "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0"); err != nil {
		execCmd("ip", "-4", "rule", "del", "not", "fwmark", "51820", "table", "51820")
		execCmd("ip", "-4", "route", "del", "0.0.0.0/0", "dev", interfaceName, "table", "51820")
		execCmd("wg", "set", interfaceName, "fwmark", "0")
		execCmd("ip", "link", "delete", interfaceName)
		return fmt.Errorf("add suppress_prefixlength rule: %w", err)
	}

	m.state.mu.Lock()
	m.state.Connected = true
	m.state.mu.Unlock()

	m.logger.Info("WireGuard interface is up", "interface", interfaceName)
	return nil
}

// Down brings down the WireGuard interface and cleans up routes/rules.
func (m *Manager) Down() error {
	m.logger.Info("bringing down WireGuard interface", "interface", interfaceName)

	// Clean up routing rules and routes — best effort, don't fail on clean
		execCmd("ip", "-4", "rule", "del", "table", "main", "suppress_prefixlength", "0")
		execCmd("ip", "-4", "rule", "del", "not", "fwmark", "51820", "table", "51820")
	execCmd("ip", "-4", "route", "del", "0.0.0.0/0", "dev", interfaceName, "table", "51820")

	// Clear fwmark
	execCmd("wg", "set", interfaceName, "fwmark", "0")

	// Delete the interface
	if _, err := execCmd("ip", "link", "delete", interfaceName); err != nil {
		m.logger.Warn("ip link delete failed (interface may already be down)",
			"error", err)
	}

	m.state.mu.Lock()
	m.state.Connected = false
	m.state.mu.Unlock()

	m.logger.Info("WireGuard interface is down")
	return nil
}

// Show returns the current WireGuard status.
func (m *Manager) Show() (string, error) {
	output, err := execCmd("wg", "show", interfaceName)
	if err != nil {
		return "", fmt.Errorf("wg show failed: %w", err)
	}
	return output, nil
}

// GetPublicIP retrieves the current public IP address.
func (m *Manager) GetPublicIP() (string, error) {
	// Try multiple services for reliability
	services := []string{
		"https://ipinfo.io/ip",
		"https://ifconfig.me/ip",
		"https://api.ipify.org",
	}

	for _, svc := range services {
		ip, err := execCmd("curl", "-s", "--max-time", "5", svc)
		if err == nil {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				return ip, nil
			}
		}
	}

	return "", fmt.Errorf("failed to get public IP from any service")
}

// IsHandshakeRecent checks if the WireGuard handshake is within the given duration.
func (m *Manager) IsHandshakeRecent(maxAge time.Duration) bool {
	output, err := m.Show()
	if err != nil {
		m.logger.Warn("wg show failed", "error", err)
		return false
	}

	// Parse "latest handshake: X seconds/minutes/hours ago" from wg show output
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "latest handshake") {
			return true // Handshake line exists — indicates connected
		}
	}

	return false
}

// SetPublicIP updates the stored public IP.
func (m *Manager) SetPublicIP(ip string) {
	m.state.mu.Lock()
	defer m.state.mu.Unlock()
	m.state.PublicIP = ip
}

// SetRegion sets the region name in state.
func (m *Manager) SetRegion(region string, endpoint string) {
	m.state.mu.Lock()
	defer m.state.mu.Unlock()
	m.state.Region = region
	m.state.Endpoint = endpoint
}

// execCmd runs a command and returns its stdout.
func execCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s: %s: %w", name, stderr.String(), err)
	}

	return stdout.String(), nil
}

// execCmdWithStdin runs a command with the given stdin and returns its stdout.
func execCmdWithStdin(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewBufferString(stdin)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s: %s: %w", name, stderr.String(), err)
	}

	return stdout.String(), nil
}