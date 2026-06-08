// pia-wg is a Docker container that acts as a WireGuard-based VPN gateway
// for Private Internet Access (PIA).
//
// It establishes and maintains a WireGuard tunnel to PIA, manages port
// forwarding, provides a lightweight HTTP API, and includes health
// monitoring with automatic recovery.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KaidenP/qbt-pia/pia-wg/internal/api"
	"github.com/KaidenP/qbt-pia/pia-wg/internal/firewall"
	"github.com/KaidenP/qbt-pia/pia-wg/internal/health"
	"github.com/KaidenP/qbt-pia/pia-wg/internal/pf"
	"github.com/KaidenP/qbt-pia/pia-wg/internal/pia"
	"github.com/KaidenP/qbt-pia/pia-wg/internal/vpn"
)

const (
	caCertPath     = "/etc/pia-wg/ca.rsa.4096.crt"
	defaultAPIPort = "8080"
)

func main() {
	logger := setupLogging()
	logger.Info("pia-wg starting up")

	// Load configuration from environment
	cfg := loadConfig(logger)

	// Create shared context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle shutdown signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Info("received signal, shutting down", "signal", sig)
		cancel()
	}()

	// Step 1: Disable IPv6
	if err := disableIPv6(logger); err != nil {
		logger.Warn("failed to disable IPv6", "error", err)
	}

	// Step 2: Create PIA API client
	piaClient, err := pia.NewClient(caCertPath, logger)
	if err != nil {
		logger.Error("failed to create PIA client", "error", err)
		os.Exit(1)
	}

	// Step 3: Authenticate and get token
	token, err := getToken(cfg, piaClient, logger)
	if err != nil {
		logger.Error("authentication failed", "error", err)
		os.Exit(1)
	}
	logger.Info("authentication successful")

	// Step 4: Resolve region — either from DIP or from server list
	var selectedRegion *pia.SelectedRegion
	var dipInfo *pia.DIPResponse
	var isDIP bool

	if cfg.PIADIPToken != "" {
		// ── DIP path: resolve the dedicated IP, skip region selection ──
		logger.Info("resolving dedicated IP token")
		dipInfo, err = piaClient.ResolveDIP(token, cfg.PIADIPToken)
		if err != nil {
			logger.Error("failed to resolve dedicated IP", "error", err)
			os.Exit(1)
		}

		selectedRegion = &pia.SelectedRegion{
			Region:       dipInfo.ID,
			WGIP:         dipInfo.IP,
			WGHostname:   dipInfo.CN,
			MetaIP:       dipInfo.IP,
			MetaHostname: dipInfo.CN,
		}
		isDIP = true

		// Override port forwarding based on DIP capability
		if !dipInfo.PortForwardCapable() {
			if cfg.EnablePortForwarding {
				logger.Warn("DIP region does not support port forwarding, disabling")
			}
			cfg.EnablePortForwarding = false
		}

		logger.Info("dedicated IP configured",
			"region", dipInfo.ID,
			"ip", dipInfo.IP,
			"hostname", dipInfo.CN,
			"pf_capable", dipInfo.PortForwardCapable())
	} else {
		// ── Normal path: select region from server list ──
		regionSelector := pia.NewRegionSelector(logger)
		serverList, err := regionSelector.FetchServerList()
		if err != nil {
			logger.Error("failed to fetch server list", "error", err)
			os.Exit(1)
		}

		selectedRegion, err = regionSelector.SelectRegion(cfg.PIARegion, serverList.Regions)
		if err != nil {
			logger.Error("failed to select region", "error", err)
			os.Exit(1)
		}
	}

	logger.Info("region selected",
		"region", selectedRegion.Region,
		"wg_ip", selectedRegion.WGIP,
		"wg_hostname", selectedRegion.WGHostname)

	// Step 5: Create VPN manager and generate keys
	vpnManager := vpn.NewManager(logger)
	vpnManager.SetRegion(selectedRegion.Region,
		fmt.Sprintf("%s:%d", selectedRegion.WGIP, 1337))

	privKey, pubKey, err := vpnManager.GenerateKeys()
	if err != nil {
		logger.Error("failed to generate WireGuard keys", "error", err)
		os.Exit(1)
	}

	// Step 6: Register WireGuard peer (DIP auth or normal auth)
	var wgResponse *pia.WireGuardResponse
	if isDIP {
		wgResponse, err = piaClient.RegisterWireGuardDIP(
			cfg.PIADIPToken, pubKey, selectedRegion.WGIP, selectedRegion.WGHostname,
		)
	} else {
		wgResponse, err = piaClient.RegisterWireGuard(
			token, pubKey, selectedRegion.WGIP, selectedRegion.WGHostname,
		)
	}
	if err != nil {
		logger.Error("failed to register WireGuard peer", "error", err)
		os.Exit(1)
	}
	logger.Info("WireGuard peer registered",
		"peer_ip", wgResponse.PeerIP,
		"server_port", wgResponse.ServerPort)

	// Step 7: Build WireGuard configuration
	if err := vpnManager.WriteConfig(
		wgResponse.PeerIP,
		privKey,
		wgResponse.ServerKey,
		selectedRegion.WGIP,
		wgResponse.ServerPort,
	); err != nil {
		logger.Error("failed to write WireGuard config", "error", err)
		os.Exit(1)
	}

	// Step 8: Bring up the WireGuard interface
	if err := vpnManager.Up(); err != nil {
		logger.Error("failed to bring up WireGuard", "error", err)
		os.Exit(1)
	}

	// Get public IP for status
	publicIP, err := vpnManager.GetPublicIP()
	if err != nil {
		logger.Warn("failed to get public IP", "error", err)
	} else {
		vpnManager.SetPublicIP(publicIP)
		logger.Info("VPN public IP", "ip", publicIP)
	}

	// Step 9: Install kill switch
	fwManager := firewall.NewManager(logger)
	fwManager.SetWGEndpoint(selectedRegion.WGIP, wgResponse.ServerPort)
	if err := fwManager.Install(); err != nil {
		logger.Error("failed to install kill switch", "error", err)
		os.Exit(1)
	}
	logger.Info("kill switch installed")

	// Step 10: Initialize port forwarding
	var pfManager *pf.Manager
	pfAPI := pf.NewPIAAPI(piaClient)

	if cfg.EnablePortForwarding {
		pfManager = pf.NewManager(pfAPI, logger)
		pfManager.SetPFGateway(selectedRegion.WGIP, selectedRegion.WGHostname)
		pfManager.StartRenewalLoop(ctx)

		logger.Info("port forwarding manager initialized")
	}

	// Step 11: Start health monitor
	vpnHealthChecker := &vpnHealthAdapter{
		manager: vpnManager,
	}
	recoveryAdapter := &recoveryAdapterType{
		vpnManager: vpnManager,
		fwManager:  fwManager,
		piaClient:  piaClient,
		pfManager:  pfManager,
		token:      &tokenRef{token: token},
		cfgRegion:  selectedRegion,
		dipToken:   cfg.PIADIPToken,
		logger:     logger,
	}

	healthMonitor := health.NewMonitor(vpnHealthChecker, recoveryAdapter, logger)
	healthMonitor.Start(ctx)

	// Step 12: Start HTTP API
	vpnAPIAdapter := &vpnAPIAdapter{manager: vpnManager, monitor: healthMonitor}
	pfAPIAdapter := &pfAPIAdapter{manager: pfManager}

	apiServer := api.New(vpnAPIAdapter, pfAPIAdapter, token, logger)

	apiPort := cfg.APIPort
	if apiPort == "" {
		apiPort = defaultAPIPort
	}

	go func() {
		if err := apiServer.Start("0.0.0.0:" + apiPort); err != nil {
			logger.Error("API server error", "error", err)
		}
	}()

	logger.Info("pia-wg startup complete", "api_port", apiPort)

	// Wait for shutdown
	<-ctx.Done()
	logger.Info("shutting down pia-wg")
}

// --- Configuration ---

type config struct {
	PIAUsername          string
	PIAPassword          string
	PIAToken             string
	PIADIPToken          string
	PIARegion            string
	EnablePortForwarding bool
	PIADNS               bool
	LogLevel             string
	APIPort              string
}

func loadConfig(logger *slog.Logger) *config {
	cfg := &config{
		PIAUsername:          os.Getenv("PIA_USERNAME"),
		PIAPassword:          os.Getenv("PIA_PASSWORD"),
		PIAToken:             os.Getenv("PIA_TOKEN"),
		PIADIPToken:          os.Getenv("PIA_DIP_TOKEN"),
		PIARegion:            os.Getenv("PIA_REGION"),
		EnablePortForwarding: envBool("PIA_ENABLE_PORT_FORWARDING", true),
		PIADNS:               envBool("PIA_DNS", true),
		LogLevel:             envString("LOG_LEVEL", "info"),
		APIPort:              envString("API_PORT", "8080"),
	}

	logger.Info("configuration loaded",
		"region", cfg.PIARegion,
		"dip", cfg.PIADIPToken != "",
		"port_forwarding", cfg.EnablePortForwarding,
		"dns", cfg.PIADNS,
		"log_level", cfg.LogLevel,
		"api_port", cfg.APIPort,
		"auth_method", authMethod(cfg),
	)

	return cfg
}

func authMethod(cfg *config) string {
	if cfg.PIADIPToken != "" {
		return "dip_token"
	}
	if cfg.PIAToken != "" {
		return "token"
	}
	if cfg.PIAUsername != "" && cfg.PIAPassword != "" {
		return "username_password"
	}
	return "none"
}

func envString(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func envBool(key string, defaultVal bool) bool {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal
	}
	switch strings.ToLower(val) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return defaultVal
	}
}

// --- Logging ---

func setupLogging() *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(os.Getenv("LOG_LEVEL")) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	handler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level:     level,
		AddSource: level == slog.LevelDebug,
	})

	return slog.New(handler)
}

// --- IPv6 ---

func disableIPv6(logger *slog.Logger) error {
	logger.Info("disabling IPv6")
	if err := writeSysctl("net.ipv6.conf.all.disable_ipv6", "1"); err != nil {
		return fmt.Errorf("disable IPv6 all: %w", err)
	}
	if err := writeSysctl("net.ipv6.conf.default.disable_ipv6", "1"); err != nil {
		return fmt.Errorf("disable IPv6 default: %w", err)
	}
	logger.Info("IPv6 disabled")
	return nil
}

func writeSysctl(key, value string) error {
	path := fmt.Sprintf("/proc/sys/%s", strings.ReplaceAll(key, ".", "/"))
	return os.WriteFile(path, []byte(value), 0644)
}

// --- Authentication ---

func getToken(cfg *config, client *pia.Client, logger *slog.Logger) (string, error) {
	// DIP still needs a PIA token to resolve the DIP and authenticate WireGuard
	if cfg.PIAToken != "" {
		logger.Info("using provided PIA_TOKEN")
		return cfg.PIAToken, nil
	}

	if cfg.PIAUsername == "" || cfg.PIAPassword == "" {
		return "", fmt.Errorf("no authentication method configured; set PIA_TOKEN or PIA_USERNAME/PIA_PASSWORD")
	}

	logger.Info("authenticating with PIA using username/password")
	token, err := client.GetToken(cfg.PIAUsername, cfg.PIAPassword)
	if err != nil {
		return "", fmt.Errorf("authentication failed: %w", err)
	}

	return token, nil
}

// --- Adapters ---

// vpnHealthAdapter adapts vpn.Manager to health.Checker.
type vpnHealthAdapter struct {
	manager *vpn.Manager
}

func (a *vpnHealthAdapter) IsHandshakeRecent(maxAge time.Duration) bool {
	return a.manager.IsHandshakeRecent(maxAge)
}

func (a *vpnHealthAdapter) GetPublicIP() (string, error) {
	return a.manager.GetPublicIP()
}

func (a *vpnHealthAdapter) SetPublicIP(ip string) {
	a.manager.SetPublicIP(ip)
}

func (a *vpnHealthAdapter) GetState() health.VPNState {
	return &vpnStateAdapter{state: a.manager.State()}
}

// vpnStateAdapter adapts vpn.State to health.VPNState.
type vpnStateAdapter struct {
	state vpn.State
}

func (a *vpnStateAdapter) Connected() bool {
	return a.state.Connected
}

func (a *vpnStateAdapter) PublicIP() string {
	return a.state.PublicIP
}

func (a *vpnStateAdapter) Region() string {
	return a.state.Region
}

// tokenRef holds a mutable token reference.
type tokenRef struct {
	mu    sync.RWMutex
	token string
}

func (t *tokenRef) Get() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.token
}

func (t *tokenRef) Set(token string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = token
}

// recoveryAdapterType adapts components to health.Recoverer.
type recoveryAdapterType struct {
	vpnManager *vpn.Manager
	fwManager  *firewall.Manager
	piaClient  *pia.Client
	pfManager  *pf.Manager
	token      *tokenRef
	cfgRegion  *pia.SelectedRegion
	dipToken   string // empty = normal auth, non-empty = DIP auth
	logger     *slog.Logger
}

func (r *recoveryAdapterType) Recover(ctx context.Context) error {
	r.logger.Warn("starting VPN recovery sequence")
	token := r.token.Get()

	// 1. Tear down existing connection
	r.logger.Info("tearing down existing connection")
	_ = r.fwManager.Flush()
	_ = r.vpnManager.Down()

	// 2. Re-generate WireGuard keys
	privKey, pubKey, err := r.vpnManager.GenerateKeys()
	if err != nil {
		return fmt.Errorf("recovery: generate keys: %w", err)
	}

	// 3. Re-register WireGuard peer
	var wgResp *pia.WireGuardResponse
	if r.dipToken != "" {
		wgResp, err = r.piaClient.RegisterWireGuardDIP(
			r.dipToken, pubKey, r.cfgRegion.WGIP, r.cfgRegion.WGHostname,
		)
	} else {
		wgResp, err = r.piaClient.RegisterWireGuard(
			token, pubKey, r.cfgRegion.WGIP, r.cfgRegion.WGHostname,
		)
	}
	if err != nil {
		// For non-DIP: try re-authenticating if the token might have expired
		if r.dipToken == "" {
			r.logger.Info("re-registration failed, attempting re-authentication")
			newToken, authErr := r.piaClient.GetToken(
				os.Getenv("PIA_USERNAME"),
				os.Getenv("PIA_PASSWORD"),
			)
			if authErr != nil {
				return fmt.Errorf("recovery: re-auth failed (original: %w, auth: %w)", err, authErr)
			}
			r.token.Set(newToken)
			token = newToken

			wgResp, err = r.piaClient.RegisterWireGuard(
				token, pubKey, r.cfgRegion.WGIP, r.cfgRegion.WGHostname,
			)
			if err != nil {
				return fmt.Errorf("recovery: re-register after re-auth: %w", err)
			}
		} else {
			return fmt.Errorf("recovery: DIP re-register failed: %w", err)
		}
	}

	// 4. Rebuild config
	if err := r.vpnManager.WriteConfig(
		wgResp.PeerIP, privKey, wgResp.ServerKey,
		r.cfgRegion.WGIP, wgResp.ServerPort,
	); err != nil {
		return fmt.Errorf("recovery: write config: %w", err)
	}

	// 5. Bring interface up
	if err := r.vpnManager.Up(); err != nil {
		return fmt.Errorf("recovery: wg-quick up: %w", err)
	}

	// 6. Reinstall kill switch
	r.fwManager.SetWGEndpoint(r.cfgRegion.WGIP, wgResp.ServerPort)
	if err := r.fwManager.Install(); err != nil {
		return fmt.Errorf("recovery: install firewall: %w", err)
	}

	// 7. Update public IP
	if ip, err := r.vpnManager.GetPublicIP(); err == nil {
		r.vpnManager.SetPublicIP(ip)
	}

	// 8. Re-bind ports if PF manager is active
	if r.pfManager != nil {
		r.pfManager.SetPFGateway(r.cfgRegion.WGIP, r.cfgRegion.WGHostname)
		if r.pfManager.HasActivePorts() {
			if err := r.pfManager.RenewAll(); err != nil {
				r.logger.Warn("recovery: port renewal failed, will retry", "error", err)
			}
		}
	}

	r.logger.Info("VPN recovery completed")
	return nil
}

// vpnAPIAdapter adapts vpn.Manager + health.Monitor to api.VPNState.
type vpnAPIAdapter struct {
	manager *vpn.Manager
	monitor *health.Monitor
}

func (a *vpnAPIAdapter) Connected() bool {
	return a.manager.State().Connected
}

func (a *vpnAPIAdapter) PublicIP() string {
	return a.manager.State().PublicIP
}

func (a *vpnAPIAdapter) Region() string {
	return a.manager.State().Region
}

func (a *vpnAPIAdapter) Endpoint() string {
	return a.manager.State().Endpoint
}

func (a *vpnAPIAdapter) Uptime() time.Duration {
	return time.Duration(0) // Handled by the API server
}

// pfAPIAdapter adapts pf.Manager to api.PFManager.
type pfAPIAdapter struct {
	manager *pf.Manager
}

func (a *pfAPIAdapter) GetAllPorts() []api.PortAssignment {
	if a.manager == nil {
		return nil
	}
	ports := a.manager.GetAllPorts()
	apiPorts := make([]api.PortAssignment, len(ports))
	for i, p := range ports {
		apiPorts[i] = api.PortAssignment{Port: p.Port, Owner: p.Owner}
	}
	return apiPorts
}

func (a *pfAPIAdapter) AcquirePort(client, token string) (*api.PortAssignment, error) {
	if a.manager == nil {
		return nil, fmt.Errorf("port forwarding is disabled")
	}
	assignment, err := a.manager.AcquirePort(client, token)
	if err != nil {
		return nil, err
	}
	return &api.PortAssignment{Port: assignment.Port, Owner: assignment.Owner}, nil
}
