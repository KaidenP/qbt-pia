// Package pia provides a client for interacting with PIA VPN APIs.
package pia

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Client is an HTTP client for PIA VPN APIs.
type Client struct {
	httpClient *http.Client
	caCertPath string
	logger     *slog.Logger
}

// NewClient creates a new PIA API client.
// The default client uses system root CAs for public API endpoints.
// The PIA CA certificate is only used for internal server-to-server
// API calls (addKey, getSignature, bindPort) via connectToTransport.
func NewClient(caCertPath string, logger *slog.Logger) (*Client, error) {
	// Verify the CA cert exists and is valid, but don't restrict the
	// default client to just this cert — system roots are needed for
	// the public token endpoint.
	if _, err := os.ReadFile(caCertPath); err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &Client{
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
		caCertPath: caCertPath,
		logger:     logger.With("component", "pia-client"),
	}, nil
}

// connectToTransport creates an HTTP transport that connects to a specific IP
// for a given hostname (analogous to curl's --connect-to).
func (c *Client) connectToTransport(hostname, serverIP string) *http.Transport {
	caCert, err := os.ReadFile(c.caCertPath)
	if err != nil {
		c.logger.Error("failed to read CA cert for transport", "error", err)
		return nil
	}
	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCert)

	return &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    caCertPool,
			MinVersion: tls.VersionTLS12,
			ServerName: hostname,
		},
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		// Override DNS: dial the server IP directly regardless of the URL hostname
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Replace the hostname portion with the server IP
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			tcpAddr := net.JoinHostPort(serverIP, port)
			return (&tls.Dialer{
				NetDialer: &net.Dialer{Timeout: 10 * time.Second},
				Config: &tls.Config{
					RootCAs:    caCertPool,
					ServerName: hostname,
					MinVersion: tls.VersionTLS12,
				},
			}).DialContext(ctx, network, tcpAddr)
		},
	}
}

// GetToken authenticates with PIA and returns an API token.
func (c *Client) GetToken(username, password string) (string, error) {
	c.logger.Info("authenticating with PIA")

	// c.logger.Info("Login Details", username, password)

	form := url.Values{}
	form.Set("username", username)
	form.Set("password", password)

	req, err := http.NewRequest(
		http.MethodPost,
		"https://www.privateinternetaccess.com/api/client/v2/token",
		bytes.NewBufferString(form.Encode()),
	)
	if err != nil {
		return "", fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token API returned status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("parse token response: %w", err)
	}

	if tokenResp.Token == "" {
		return "", fmt.Errorf("token response did not contain a token")
	}

	c.logger.Info("successfully authenticated with PIA")
	return tokenResp.Token, nil
}

// RegisterWireGuard registers a WireGuard public key with PIA and returns peer configuration.
func (c *Client) RegisterWireGuard(token, pubKey, serverIP, hostname string) (*WireGuardResponse, error) {
	c.logger.Info("registering WireGuard peer", "hostname", hostname, "serverIP", serverIP)

	transport := c.connectToTransport(hostname, serverIP)
	if transport == nil {
		return nil, fmt.Errorf("failed to create connect-to transport")
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	reqURL := fmt.Sprintf("https://%s:1337/addKey?pt=%s&pubkey=%s",
		hostname, url.QueryEscape(token), url.QueryEscape(pubKey))

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create addKey request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("addKey request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read addKey response: %w", err)
	}

	var wgResp WireGuardResponse
	if err := json.Unmarshal(body, &wgResp); err != nil {
		return nil, fmt.Errorf("parse addKey response: %w", err)
	}

	if wgResp.Status != "OK" {
		return nil, fmt.Errorf("addKey returned non-OK status: %s", string(body))
	}

	c.logger.Info("wireguard peer registered",
		"peerIP", wgResp.PeerIP,
		"serverPort", wgResp.ServerPort)

	return &wgResp, nil
}

// GetPFSignature obtains a port forwarding signature from PIA.
func (c *Client) GetPFSignature(token, gatewayIP, hostname string) (*PFSignature, error) {
	c.logger.Info("obtaining port forwarding signature", "hostname", hostname)

	transport := c.connectToTransport(hostname, gatewayIP)
	if transport == nil {
		return nil, fmt.Errorf("failed to create connect-to transport for PF")
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	reqURL := fmt.Sprintf("https://%s:19999/getSignature?token=%s",
		hostname, url.QueryEscape(token))

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create getSignature request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("getSignature request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read getSignature response: %w", err)
	}

	var pfResp PFSignature
	if err := json.Unmarshal(body, &pfResp); err != nil {
		return nil, fmt.Errorf("parse getSignature response: %w", err)
	}

	if pfResp.Status != "OK" {
		return nil, fmt.Errorf("getSignature returned non-OK status: %s", string(body))
	}

	c.logger.Info("port forwarding signature obtained")
	return &pfResp, nil
}

// BindPort binds a port forwarding assignment via PIA's API.
func (c *Client) BindPort(payload, signature, gatewayIP, hostname string) error {
	c.logger.Debug("binding port", "hostname", hostname)

	transport := c.connectToTransport(hostname, gatewayIP)
	if transport == nil {
		return fmt.Errorf("failed to create connect-to transport for bindPort")
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	reqURL := fmt.Sprintf("https://%s:19999/bindPort?payload=%s&signature=%s",
		hostname,
		url.QueryEscape(payload),
		url.QueryEscape(signature))

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return fmt.Errorf("create bindPort request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("bindPort request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read bindPort response: %w", err)
	}

	var bindResp BindPortResponse
	if err := json.Unmarshal(body, &bindResp); err != nil {
		return fmt.Errorf("parse bindPort response: %w", err)
	}

	if bindResp.Status != "OK" {
		return fmt.Errorf("bindPort returned non-OK status: %s", string(body))
	}

	c.logger.Debug("port bound successfully")
	return nil
}

// ResolveDIP resolves a dedicated IP token and returns the DIP details.
func (c *Client) ResolveDIP(piaToken, dipToken string) (*DIPResponse, error) {
	c.logger.Info("resolving dedicated IP token")

	bodyPayload := fmt.Sprintf(`{"tokens":["%s"]}`, dipToken)
	req, err := http.NewRequest(
		http.MethodPost,
		"https://www.privateinternetaccess.com/api/client/v2/dedicated_ip",
		bytes.NewBufferString(bodyPayload),
	)
	if err != nil {
		return nil, fmt.Errorf("create DIP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Token "+piaToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DIP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read DIP response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DIP API returned status %d: %s", resp.StatusCode, string(body))
	}

	var dipResponses []DIPResponse
	if err := json.Unmarshal(body, &dipResponses); err != nil {
		return nil, fmt.Errorf("parse DIP response: %w", err)
	}

	if len(dipResponses) == 0 {
		return nil, fmt.Errorf("DIP API returned empty response")
	}

	dip := &dipResponses[0]
	if dip.Status != "active" {
		return nil, fmt.Errorf("DIP token status is %q, expected \"active\"", dip.Status)
	}

	c.logger.Info("dedicated IP resolved",
		"ip", dip.IP,
		"hostname", dip.CN,
		"pf_capable", dip.PortForwardCapable())

	return dip, nil
}

// RegisterWireGuardDIP registers a WireGuard public key with PIA using
// a dedicated IP token for authentication (HTTP Basic auth instead of query param).
func (c *Client) RegisterWireGuardDIP(dipToken, pubKey, serverIP, hostname string) (*WireGuardResponse, error) {
	c.logger.Info("registering WireGuard peer via DIP", "hostname", hostname, "serverIP", serverIP)

	transport := c.connectToTransport(hostname, serverIP)
	if transport == nil {
		return nil, fmt.Errorf("failed to create connect-to transport for DIP")
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	reqURL := fmt.Sprintf("https://%s:1337/addKey?pubkey=%s",
		hostname, url.QueryEscape(pubKey))

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create DIP addKey request: %w", err)
	}

	// DIP uses HTTP Basic auth: username="dedicated_ip_<DIP_TOKEN>", password="<WG_SERVER_IP>"
	req.SetBasicAuth("dedicated_ip_"+dipToken, serverIP)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DIP addKey request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read DIP addKey response: %w", err)
	}

	var wgResp WireGuardResponse
	if err := json.Unmarshal(body, &wgResp); err != nil {
		return nil, fmt.Errorf("parse DIP addKey response: %w", err)
	}

	if wgResp.Status != "OK" {
		return nil, fmt.Errorf("DIP addKey returned non-OK status: %s", string(body))
	}

	c.logger.Info("DIP wireguard peer registered",
		"peerIP", wgResp.PeerIP,
		"serverPort", wgResp.ServerPort)

	return &wgResp, nil
}

// DecodePFPayload decodes a base64-encoded port forwarding payload.
func DecodePFPayload(payloadB64 string) (*PFPayload, error) {
	decoded, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("decode PF payload base64: %w", err)
	}

	var pfPayload PFPayload
	if err := json.Unmarshal(decoded, &pfPayload); err != nil {
		return nil, fmt.Errorf("parse PF payload JSON: %w", err)
	}

	return &pfPayload, nil
}
