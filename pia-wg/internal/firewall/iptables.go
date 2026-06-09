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

var (
	dockerBridges = []string{"docker0", "br-"}
	privateRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
)

// Manager installs and removes iptables rules for the VPN kill switch.
type Manager struct {
	logger     *slog.Logger
	wgEndpoint string
	wgPort     int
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
// Rules are applied atomically using iptables-save/restore.
func (m *Manager) Install() error {
	m.logger.Info("installing kill switch iptables rules")

	save, err := runIPTablesSave()
	if err != nil {
		return fmt.Errorf("save current rules: %w", err)
	}

	var sb strings.Builder
	inFilter := false
	for _, line := range strings.Split(save, "\n") {
		switch {
		case line == "*filter":
			inFilter = true
			sb.WriteString(line + "\n")
		case inFilter && line == "COMMIT":
			m.writeNewRules(&sb)
			sb.WriteString(line + "\n")
			inFilter = false
		case inFilter && strings.Contains(line, chainName):
			continue
		default:
			sb.WriteString(line + "\n")
		}
	}

	m.logger.Info("kill switch installed successfully")
	return runIPTablesRestore(sb.String())
}

func (m *Manager) writeNewRules(sb *strings.Builder) {
	w := func(format string, args ...any) {
		sb.WriteString(fmt.Sprintf(format, args...))
		sb.WriteByte('\n')
	}

	w(":%s - [0:0]", chainName)
	w("-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", chainName)
	w("-A %s -i lo -j ACCEPT", chainName)
	w("-A %s -o lo -j ACCEPT", chainName)

	if m.wgEndpoint != "" && m.wgPort > 0 {
		w("-A %s -d %s -j ACCEPT", chainName, m.wgEndpoint)
		w("-A %s -s %s -j ACCEPT", chainName, m.wgEndpoint)
	}

	w("-A %s -o %s -j ACCEPT", chainName, iface)
	w("-A %s -i %s -j ACCEPT", chainName, iface)

	for _, br := range dockerBridges {
		if bridgeExists(br) {
			w("-A %s -i %s -j ACCEPT", chainName, br)
			w("-A %s -o %s -j ACCEPT", chainName, br)
		}
	}

	for _, cidr := range privateRanges {
		w("-A %s -d %s -j ACCEPT", chainName, cidr)
	}

	w("-A OUTPUT -j %s", chainName)
	w("-A %s -j DROP", chainName)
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

// runIPTablesSave returns the current iptables ruleset.
func runIPTablesSave() (string, error) {
	cmd := exec.Command("iptables-save")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("iptables-save: %w", err)
	}
	return string(output), nil
}

// runIPTablesRestore applies iptables rules atomically.
func runIPTablesRestore(rules string) error {
	cmd := exec.Command("iptables-restore")
	cmd.Stdin = strings.NewReader(rules)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("iptables-restore: %s: %w",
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
