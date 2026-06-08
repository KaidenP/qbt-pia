// Package firewall implements a kill switch using iptables rules.
//
// The kill switch ensures all traffic flows through the VPN tunnel. If the
// tunnel fails, all egress is blocked — no fallback to the host network.
package firewall

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

const (
	chainName = "PIA_WG"
	iface     = "pia"
)

// Manager installs and removes iptables rules for the VPN kill switch.
type Manager struct {
	logger      *slog.Logger
	wgEndpoint  string
	wgPort      int
}

// NewManager creates a new firewall manager.
func NewManager(logger *slog.Logger) *Manager {
	return &Manager{
		logger: logger.With("component", "firewall"),
	}
}

// SetWGEndpoint sets the WireGuard server endpoint for the allow rule.
func (m *Manager) SetWGEndpoint(endpoint string, port int) {
	m.wgEndpoint = endpoint
	m.wgPort = port
}

// Install creates the kill switch iptables rules.
// Rules are applied in a custom chain for easy cleanup.
func (m *Manager) Install() error {
	m.logger.Info("installing kill switch iptables rules")

	// Create a custom chain
	if err := runIPTables("-N", chainName); err != nil {
		// Chain may already exist
		m.logger.Debug("chain may already exist", "error", err)
	}

	// Flush the chain first
	_ = runIPTables("-F", chainName)

	// Allow loopback
	if err := runIPTables("-A", chainName, "-i", "lo", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("add loopback input rule: %w", err)
	}
	if err := runIPTables("-A", chainName, "-o", "lo", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("add loopback output rule: %w", err)
	}

	// Allow established/related connections
	if err := runIPTables("-A", chainName, "-m", "conntrack",
		"--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("add conntrack rule: %w", err)
	}

	// Allow outbound to WireGuard server endpoint
	if m.wgEndpoint != "" && m.wgPort > 0 {
		rule := fmt.Sprintf("-A %s -d %s -p udp --dport %d -j ACCEPT",
			chainName, m.wgEndpoint, m.wgPort)
		if err := runIPTables(strings.Fields(rule)...); err != nil {
			return fmt.Errorf("add WG endpoint rule: %w", err)
		}
	}

	// Allow traffic through WireGuard interface
	if err := runIPTables("-A", chainName, "-o", iface, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("add WG iface output rule: %w", err)
	}

	// Allow traffic from WireGuard interface (responses)
	if err := runIPTables("-A", chainName, "-i", iface, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("add WG iface input rule: %w", err)
	}

	// Allow Docker bridge network for internal DNS resolution (127.0.0.11)
	// Docker bridge is usually docker0, but detect it
	dockerBridges := []string{"docker0", "br-"}
	for _, br := range dockerBridges {
		if bridgeExists(br) {
			if err := runIPTables("-A", chainName, "-i", br, "-j", "ACCEPT"); err != nil {
				m.logger.Warn("failed to add docker bridge input rule", "bridge", br, "error", err)
			}
			if err := runIPTables("-A", chainName, "-o", br, "-j", "ACCEPT"); err != nil {
				m.logger.Warn("failed to add docker bridge output rule", "bridge", br, "error", err)
			}
		}
	}

	// Allow RFC1918 private address ranges for LAN access
	privateRanges := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	for _, cidr := range privateRanges {
		if err := runIPTables("-A", chainName, "-d", cidr, "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("add private range rule %s: %w", cidr, err)
		}
	}

	// Wire the custom chain into INPUT and OUTPUT (append to ensure we're last)
	// First, remove any existing jump rules to our chain to avoid duplicates
	_ = runIPTables("-D", "INPUT", "-j", chainName)
	_ = runIPTables("-D", "OUTPUT", "-j", chainName)

	// Append default-jump to our chain at the end of the built-in chains
	if err := runIPTables("-A", "OUTPUT", "-j", chainName); err != nil {
		return fmt.Errorf("add OUTPUT chain jump: %w", err)
	}

	// Also apply DROP default policy to prevent leaks through other chains
	// Set the default policy on OUTPUT to DROP as a safety net
	// Note: We append and let our chain ACCEPT allowed traffic; anything
	// that falls through hits the built-in default (ACCEPT) — but our chain
	// ending with a DROP would block what our rules don't cover.
	// Instead, append a DROP at the end of our custom chain.
	if err := runIPTables("-A", chainName, "-j", "DROP"); err != nil {
		return fmt.Errorf("add default drop rule: %w", err)
	}

	m.logger.Info("kill switch installed successfully")
	return nil
}

// Remove flushes and removes the custom iptables chain.
func (m *Manager) Remove() error {
	m.logger.Info("removing kill switch iptables rules")

	// Remove jump rules from built-in chains
	_ = runIPTables("-D", "INPUT", "-j", chainName)
	_ = runIPTables("-D", "OUTPUT", "-j", chainName)

	// Flush and delete the custom chain
	_ = runIPTables("-F", chainName)
	_ = runIPTables("-X", chainName)

	m.logger.Info("kill switch removed")
	return nil
}

// Flush removes all rules in our chain (without deleting the chain).
func (m *Manager) Flush() error {
	_ = runIPTables("-D", "INPUT", "-j", chainName)
	_ = runIPTables("-D", "OUTPUT", "-j", chainName)
	_ = runIPTables("-F", chainName)
	return nil
}

// runIPTables executes an iptables command.
func runIPTables(args ...string) error {
	cmd := exec.Command("iptables", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("iptables %s: %s: %w", strings.Join(args, " "),
			strings.TrimSpace(string(output)), err)
	}
	return nil
}

// bridgeExists checks if a network bridge interface exists.
func bridgeExists(name string) bool {
	// Try exact match first
	if _, err := exec.Command("ip", "link", "show", name).CombinedOutput(); err == nil {
		return true
	}

	// For prefix matches (br-*), check all interfaces
	if strings.HasSuffix(name, "-") {
		output, err := exec.Command("ip", "-o", "link", "show", "type", "bridge").Output()
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ifname := strings.TrimRight(fields[1], ":")
				if strings.HasPrefix(ifname, strings.TrimSuffix(name, "-")) {
					return true
				}
			}
		}
	}

	return false
}