// Package health monitors the VPN connection and triggers recovery if needed.
package health

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	checkInterval = 30 * time.Second
	failureLimit  = 3
)

// Checker performs health checks on the VPN.
type Checker interface {
	IsHandshakeRecent(maxAge time.Duration) bool
	GetPublicIP() (string, error)
	SetPublicIP(ip string)
	GetState() VPNState
}

// VPNState provides access to the current VPN state.
type VPNState interface {
	Connected() bool
	PublicIP() string
	Region() string
}

// Recoverer handles VPN recovery.
type Recoverer interface {
	Recover(ctx context.Context) error
}

// Monitor periodically checks VPN health and triggers recovery if needed.
type Monitor struct {
	checker    Checker
	recoverer  Recoverer
	logger     *slog.Logger
	failures   int
	mu         sync.Mutex
	recovering bool
}

// NewMonitor creates a new health monitor.
func NewMonitor(checker Checker, recoverer Recoverer, logger *slog.Logger) *Monitor {
	return &Monitor{
		checker:   checker,
		recoverer: recoverer,
		logger:    logger.With("component", "health-monitor"),
	}
}

// Start begins the health monitoring loop.
func (m *Monitor) Start(ctx context.Context) {
	m.logger.Info("starting health monitor", "interval", checkInterval)

	go func() {
		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()

		// Give the VPN time to establish on first check
		time.Sleep(15 * time.Second)

		for {
			select {
			case <-ctx.Done():
				m.logger.Info("health monitor stopped")
				return
			case <-ticker.C:
				m.check()
			}
		}
	}()
}

// check performs a single health check.
func (m *Monitor) check() {
	m.mu.Lock()
	if m.recovering {
		m.mu.Unlock()
		m.logger.Debug("skipping health check, recovery in progress")
		return
	}
	m.mu.Unlock()

	state := m.checker.GetState()
	if !state.Connected() {
		m.logger.Warn("VPN not connected, triggering recovery")
		m.triggerRecovery()
		return
	}

	// Check WireGuard handshake
	handshakeOK := m.checker.IsHandshakeRecent(5 * time.Minute)
	if !handshakeOK {
		m.logger.Warn("WireGuard handshake not recent")
		m.recordFailure()
		return
	}

	// Verify public IP
	ip, err := m.checker.GetPublicIP()
	if err != nil {
		m.logger.Warn("failed to get public IP", "error", err)
		m.recordFailure()
		return
	}

	// Only log IP changes
	prevIP := state.PublicIP()
	if prevIP != "" && prevIP != ip {
		m.logger.Info("public IP changed", "previous", prevIP, "current", ip)
	}
	m.checker.SetPublicIP(ip)

	// Reset failures on successful check
	m.mu.Lock()
	if m.failures > 0 {
		m.logger.Info("health check passed, resetting failure count",
			"previous_failures", m.failures)
	}
	m.failures = 0
	m.mu.Unlock()

	m.logger.Debug("health check passed", "public_ip", ip)
}

// recordFailure increments the failure counter and triggers recovery if limit reached.
func (m *Monitor) recordFailure() {
	m.mu.Lock()
	m.failures++
	failures := m.failures
	m.mu.Unlock()

	m.logger.Warn("health check failed",
		"failures", failures,
		"limit", failureLimit)

	if failures >= failureLimit {
		m.triggerRecovery()
	}
}

// triggerRecovery starts the recovery process in a separate goroutine.
func (m *Monitor) triggerRecovery() {
	m.mu.Lock()
	if m.recovering {
		m.mu.Unlock()
		return
	}
	m.recovering = true
	m.mu.Unlock()

	m.logger.Warn("triggering VPN recovery")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		if err := m.recoverer.Recover(ctx); err != nil {
			m.logger.Error("VPN recovery failed", "error", err)
		} else {
			m.logger.Info("VPN recovery completed successfully")
		}

		m.mu.Lock()
		m.failures = 0
		m.recovering = false
		m.mu.Unlock()
	}()
}

// IsHealthy returns whether the monitor considers the VPN healthy.
func (m *Monitor) IsHealthy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failures < failureLimit && !m.recovering
}

// IsRecovering returns whether recovery is in progress.
func (m *Monitor) IsRecovering() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recovering
}