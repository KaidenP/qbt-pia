// Package pia provides types for interacting with Private Internet Access APIs.
package pia

import "strings"

// Region represents a PIA VPN server region.
type Region struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	PortForward bool   `json:"port_forward"`
	Geo         bool   `json:"geo"`
	Servers     Servers `json:"servers"`
}

// Servers contains server IPs and hostnames for different protocols.
type Servers struct {
	Meta    []ServerEntry `json:"meta"`
	WG      []ServerEntry `json:"wg"`
	OVPNTCP []ServerEntry `json:"ovpntcp"`
	OVPNUDP []ServerEntry `json:"ovpnudp"`
}

// ServerEntry represents a single server endpoint.
type ServerEntry struct {
	IP string `json:"ip"`
	CN string `json:"cn"`
}

// ServerListResponse is the top-level response from the PIA server list API.
type ServerListResponse struct {
	Groups  []string `json:"groups"`
	Regions []Region `json:"regions"`
}

// WireGuardResponse is the response from the PIA WireGuard addKey API.
type WireGuardResponse struct {
	Status     string   `json:"status"`
	PeerIP     string   `json:"peer_ip"`
	ServerKey  string   `json:"server_key"`
	ServerPort int      `json:"server_port"`
	DNSServers []string `json:"dns_servers"`
}

// PFSignature is the response from the PIA port forwarding getSignature API.
type PFSignature struct {
	Status    string `json:"status"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// PFPayload is the decoded base64 payload from a PFSignature.
type PFPayload struct {
	Token     string `json:"token"`
	Port      int    `json:"port"`
	ExpiresAt string `json:"expires_at"`
}

// BindPortResponse is the response from the PIA port forwarding bindPort API.
type BindPortResponse struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// TokenResponse is the response from the PIA authentication API.
type TokenResponse struct {
	Token string `json:"token"`
}

// SelectedRegion holds the selected region's connection details.
type SelectedRegion struct {
	Region       string
	WGIP         string
	WGHostname   string
	MetaIP       string
	MetaHostname string
}

// DIPResponse is the response from the PIA dedicated IP API.
type DIPResponse struct {
	IP        string `json:"ip"`
	CN        string `json:"cn"`
	ID        string `json:"id"`
	DIPExpire int64  `json:"dip_expire"`
	Status    string `json:"status"`
}

// PortForwardCapable returns whether the DIP region supports port forwarding.
// US-based dedicated IPs do not support port forwarding.
func (d *DIPResponse) PortForwardCapable() bool {
	// DIP IDs starting with "us_" are not PF-capable
	return d.Status == "active" && !strings.HasPrefix(d.ID, "us_")
}