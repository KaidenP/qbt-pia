// Package api provides the HTTP API for the pia-wg container.
package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// VPNState provides VPN status information to the API.
type VPNState interface {
	Connected() bool
	PublicIP() string
	Region() string
	Endpoint() string
	Uptime() time.Duration
}

// PFManager provides port forwarding status to the API.
type PFManager interface {
	GetAllPorts() []PortAssignment
	AcquirePort(client, token string) (*PortAssignment, error)
}

// PortAssignment represents a port assigned to a client.
type PortAssignment struct {
	Port  int    `json:"port"`
	Owner string `json:"owner"`
}

// Server serves the HTTP API.
type Server struct {
	vpn     VPNState
	pf      PFManager
	pfToken string
	logger  *slog.Logger
	startAt time.Time
	server  *http.Server
}

// New creates a new API server.
func New(vpnState VPNState, pfManager PFManager, pfToken string, logger *slog.Logger) *Server {
	return &Server{
		vpn:     vpnState,
		pf:      pfManager,
		pfToken: pfToken,
		logger:  logger.With("component", "api"),
		startAt: time.Now(),
	}
}

// Start begins serving the HTTP API on the given address.
func (s *Server) Start(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/ports", s.handlePorts)
	mux.HandleFunc("/ports/request", s.handlePortRequest)

	s.server = &http.Server{
		Addr:         addr,
		Handler:      loggingMiddleware(mux, s.logger),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	s.logger.Info("starting HTTP API", "addr", addr)
	return s.server.ListenAndServe()
}

// Stop gracefully shuts down the API server.
func (s *Server) Stop() error {
	if s.server != nil {
		return s.server.Close()
	}
	return nil
}

// handleHealth returns the health status of the VPN.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	uptime := time.Since(s.startAt).Seconds()

	resp := map[string]interface{}{
		"status":        "healthy",
		"vpn_connected": s.vpn.Connected(),
		"public_ip":     s.vpn.PublicIP(),
		"region":        s.vpn.Region(),
		"uptime":        int(uptime),
	}

	if !s.vpn.Connected() {
		resp["status"] = "degraded"
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleStatus returns the full status of the VPN and port forwarding.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	resp := map[string]interface{}{
		"vpn": map[string]interface{}{
			"connected": s.vpn.Connected(),
			"region":    s.vpn.Region(),
			"endpoint":  s.vpn.Endpoint(),
		},
		"ports": s.pf.GetAllPorts(),
	}

	writeJSON(w, http.StatusOK, resp)
}

// handlePorts returns all port assignments.
func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	ports := s.pf.GetAllPorts()
	writeJSON(w, http.StatusOK, ports)
}

// handlePortRequest handles port assignment requests.
func (s *Server) handlePortRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req struct {
		Client string `json:"client"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON: %s", err))
		return
	}

	if req.Client == "" {
		httpError(w, http.StatusBadRequest, "client field is required")
		return
	}

	assignment, err := s.pf.AcquirePort(req.Client, s.pfToken)
	if err != nil {
		s.logger.Error("port acquisition failed", "client", req.Client, "error", err)
		httpError(w, http.StatusInternalServerError, fmt.Sprintf("port acquisition failed: %s", err))
		return
	}

	resp := map[string]int{"port": assignment.Port}
	writeJSON(w, http.StatusOK, resp)
}

// writeJSON writes a JSON response.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// httpError writes an error JSON response.
func httpError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// loggingMiddleware logs all HTTP requests.
func loggingMiddleware(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		logger.Debug("HTTP request",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr)
		next.ServeHTTP(w, r)
		logger.Debug("HTTP response",
			"method", r.Method,
			"path", r.URL.Path,
			"duration", time.Since(start))
	})
}