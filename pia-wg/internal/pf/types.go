package pf

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// pfPayload is the decoded base64 payload from a PIA port forwarding signature.
type pfPayload struct {
	Token     string `json:"token"`
	Port      int    `json:"port"`
	ExpiresAt string `json:"expires_at"`
}

// decodePFPayload decodes a base64-encoded port forwarding payload.
func decodePFPayload(payloadB64 string) (*pfPayload, error) {
	decoded, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("decode PF payload base64: %w", err)
	}

	var pfp pfPayload
	if err := json.Unmarshal(decoded, &pfp); err != nil {
		return nil, fmt.Errorf("parse PF payload JSON: %w", err)
	}

	return &pfp, nil
}