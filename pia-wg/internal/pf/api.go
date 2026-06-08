package pf

import (
	"github.com/KaidenP/qbt-pia/pia-wg/internal/pia"
)

// PIAHTTPAPI adapts the pia.Client to the pf.PIAAPI interface.
type PIAHTTPAPI struct {
	client *pia.Client
}

// NewPIAAPI creates a new PIA API adapter for port forwarding.
func NewPIAAPI(client *pia.Client) *PIAHTTPAPI {
	return &PIAHTTPAPI{client: client}
}

// GetPFSignature obtains a port forwarding signature from PIA.
func (a *PIAHTTPAPI) GetPFSignature(token, gatewayIP, hostname string) (string, string, error) {
	sig, err := a.client.GetPFSignature(token, gatewayIP, hostname)
	if err != nil {
		return "", "", err
	}
	return sig.Payload, sig.Signature, nil
}

// BindPort binds a port forwarding assignment.
func (a *PIAHTTPAPI) BindPort(payload, signature, gatewayIP, hostname string) error {
	return a.client.BindPort(payload, signature, gatewayIP, hostname)
}

// GetToken authenticates and returns a token (convenience).
func (a *PIAHTTPAPI) GetToken(username, password string) (string, error) {
	return a.client.GetToken(username, password)
}

// RegisterWireGuard registers a WireGuard public key.
func (a *PIAHTTPAPI) RegisterWireGuard(token, pubKey, serverIP, hostname string) (*pia.WireGuardResponse, error) {
	return a.client.RegisterWireGuard(token, pubKey, serverIP, hostname)
}

// DecodePFPayload decodes a base64 port forwarding payload.
func DecodePFPayload(payloadB64 string) (*pia.PFPayload, error) {
	return pia.DecodePFPayload(payloadB64)
}

// Ensure interface compliance at compile time.
var _ PIAAPI = (*PIAHTTPAPI)(nil)