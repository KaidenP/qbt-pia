// Package pf manages PIA port forwarding — acquisition, binding, lease renewal, and ownership.
package pf

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	renewInterval = 15 * time.Minute
	maxRetries    = 5
)

// PortAssignment represents a port assigned to a client.
type PortAssignment struct {
	Port  int    `json:"port"`
	Owner string `json:"owner"`
}

// PIAAPI defines the interface for PIA port forwarding API calls.
type PIAAPI interface {
	GetPFSignature(token, gatewayIP, hostname string) (payload string, signature string, err error)
	BindPort(payload, signature, gatewayIP, hostname string) error
}

// Manager handles port forwarding lifecycle.
type Manager struct {
	mu        sync.RWMutex
	ports     map[string]*PortAssignment // client name -> assignment
	payload   string
	signature string
	gatewayIP string
	hostname  string
	api       PIAAPI
	clientID  string // unique identifier for token reuse
	logger    *slog.Logger
}

// NewManager creates a new port forwarding manager.
func NewManager(api PIAAPI, logger *slog.Logger) *Manager {
	return &Manager{
		ports:  make(map[string]*PortAssignment),
		api:    api,
		logger: logger.With("component", "pf-manager"),
	}
}

// SetPFGateway configures the PF gateway details.
func (m *Manager) SetPFGateway(gatewayIP, hostname string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gatewayIP = gatewayIP
	m.hostname = hostname
}

// SetSignature stores the payload and signature for port binding.
func (m *Manager) SetSignature(payload, signature string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.payload = payload
	m.signature = signature
}

// AcquirePort gets or creates a port assignment for a client.
// If the client already has a port, it returns the existing one.
func (m *Manager) AcquirePort(client string, token string) (*PortAssignment, error) {
	m.mu.Lock()
	// Check for existing assignment
	if existing, ok := m.ports[client]; ok {
		m.mu.Unlock()
		m.logger.Info("returning existing port for client",
			"client", client, "port", existing.Port)
		return existing, nil
	}

	// Check if we need a new port (first client)
	if len(m.ports) == 0 {
		m.mu.Unlock()
		return m.newPortAssignment(client, token)
	}

	// Return the first existing port for a new client (port reuse)
	// for _, assignment := range m.ports {
	// 	newAssignment := &PortAssignment{
	// 		Port:  assignment.Port,
	// 		Owner: client,
	// 	}
	// 	m.ports[client] = newAssignment
	// 	m.mu.Unlock()
	// 	m.logger.Info("assigned existing port to new client",
	// 		"client", client, "port", newAssignment.Port)
	// 	return newAssignment, nil
	// }

	m.mu.Unlock()
	return m.newPortAssignment(client, token)
}

// newPortAssignment acquires a new forwarded port from PIA.
func (m *Manager) newPortAssignment(client, token string) (*PortAssignment, error) {
	m.logger.Info("acquiring new port for client", "client", client)

	if m.gatewayIP == "" || m.hostname == "" {
		return nil, fmt.Errorf("PF gateway not configured")
	}

	payload, signature, err := m.api.GetPFSignature(token, m.gatewayIP, m.hostname)
	if err != nil {
		return nil, fmt.Errorf("get PF signature: %w", err)
	}

	// Decode payload to get the port number
	pfPayload, err := decodePFPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("decode PF payload: %w", err)
	}

	m.mu.Lock()
	m.payload = payload
	m.signature = signature
	assignment := &PortAssignment{
		Port:  pfPayload.Port,
		Owner: client,
	}
	m.ports[client] = assignment
	m.mu.Unlock()

	// Bind the port
	if err := m.api.BindPort(payload, signature, m.gatewayIP, m.hostname); err != nil {
		// Don't fail — the port is assigned; binding will retry
		m.logger.Warn("initial port bind failed, will retry", "error", err, "port", pfPayload.Port)
	} else {
		m.logger.Info("port bound successfully", "port", pfPayload.Port, "client", client)
	}

	return assignment, nil
}

// GetAllPorts returns all current port assignments.
func (m *Manager) GetAllPorts() []PortAssignment {
	m.mu.RLock()
	defer m.mu.RUnlock()

	assignments := make([]PortAssignment, 0, len(m.ports))
	for _, a := range m.ports {
		assignments = append(assignments, *a)
	}
	return assignments
}

// RenewAll binds all active ports to keep leases alive.
func (m *Manager) RenewAll() error {
	m.mu.RLock()
	payload := m.payload
	signature := m.signature
	gatewayIP := m.gatewayIP
	hostname := m.hostname
	hasPorts := len(m.ports) > 0
	m.mu.RUnlock()

	if !hasPorts || payload == "" || signature == "" {
		return nil // Nothing to renew
	}

	m.logger.Info("renewing port forwarding leases")

	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		if err := m.api.BindPort(payload, signature, gatewayIP, hostname); err != nil {
			lastErr = err
			m.logger.Warn("port renewal failed",
				"attempt", attempt+1, "max", maxRetries, "error", err)
			backoff := time.Duration(1<<uint(attempt)) * time.Second
			time.Sleep(backoff)
			continue
		}
		m.logger.Info("port leases renewed successfully")
		return nil
	}

	return fmt.Errorf("port renewal failed after %d retries: %w", maxRetries, lastErr)
}

// StartRenewalLoop starts a background goroutine that renews port leases.
func (m *Manager) StartRenewalLoop(ctx context.Context) {
	m.logger.Info("starting port forwarding renewal loop",
		"interval", renewInterval)

	go func() {
		ticker := time.NewTicker(renewInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				m.logger.Info("port renewal loop stopped")
				return
			case <-ticker.C:
				if err := m.RenewAll(); err != nil {
					m.logger.Error("port renewal error", "error", err)
				}
			}
		}
	}()
}

// GetPayload returns the current payload and signature (thread-safe).
func (m *Manager) GetPayload() (string, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.payload, m.signature
}

// Reset clears all port assignments (used during VPN recovery).
func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ports = make(map[string]*PortAssignment)
	m.payload = ""
	m.signature = ""
}

// HasActivePorts returns true if any ports are assigned.
func (m *Manager) HasActivePorts() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.ports) > 0
}
