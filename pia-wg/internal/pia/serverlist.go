package pia

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	serverListURL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
)

// RegionSelector handles server list fetching and region selection.
type RegionSelector struct {
	client  *http.Client
	logger  *slog.Logger
}

// NewRegionSelector creates a new region selector.
func NewRegionSelector(logger *slog.Logger) *RegionSelector {
	return &RegionSelector{
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
		logger: logger.With("component", "region-selector"),
	}
}

// FetchServerList retrieves the PIA server list.
func (rs *RegionSelector) FetchServerList() (*ServerListResponse, error) {
	rs.logger.Info("fetching PIA server list")

	resp, err := rs.client.Get(serverListURL)
	if err != nil {
		return nil, fmt.Errorf("fetch server list: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read server list: %w", err)
	}

	// The server list may have multiple JSON objects separated by newlines.
	// We only need the first one (full server list).
	var serverList ServerListResponse
	if err := json.Unmarshal(body, &serverList); err != nil {
		return nil, fmt.Errorf("parse server list: %w", err)
	}

	rs.logger.Info("server list fetched",
		"regions", len(serverList.Regions))

	return &serverList, nil
}

// FilterPortForwardRegions filters regions that support port forwarding.
func FilterPortForwardRegions(regions []Region) []Region {
	filtered := make([]Region, 0, len(regions))
	for _, r := range regions {
		if r.PortForward {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// SelectRegion selects the best region based on latency or user preference.
// If preferredRegion is empty, the lowest-latency region is selected.
func (rs *RegionSelector) SelectRegion(preferredRegion string, regions []Region) (*SelectedRegion, error) {
	if len(regions) == 0 {
		return nil, fmt.Errorf("no regions available")
	}

	// Filter to port-forward capable regions
	pfRegions := FilterPortForwardRegions(regions)
	if len(pfRegions) == 0 {
		return nil, fmt.Errorf("no port-forward-capable regions found")
	}
	rs.logger.Info("filtered to PF regions", "count", len(pfRegions))

	// If a preferred region is specified, find it
	if preferredRegion != "" {
		for _, r := range pfRegions {
			if r.ID == preferredRegion {
				rs.logger.Info("using preferred region", "region", r.ID, "name", r.Name)
				return rs.regionToSelected(&r)
			}
		}
		rs.logger.Warn("preferred region not found in PF-capable list, falling back to auto-select",
			"preferred", preferredRegion)
	}

	// Measure latency to each region's meta server
	rs.logger.Info("measuring latency to regions", "count", len(pfRegions))

	type regionResult struct {
		region  Region
		latency time.Duration
		err     error
	}
	results := make(chan regionResult, len(pfRegions))

	maxLatency := 2 * time.Second

	for _, r := range pfRegions {
		go func(region Region) {
			if len(region.Servers.Meta) == 0 {
				results <- regionResult{region: region, err: fmt.Errorf("no meta server")}
				return
			}
			latency, err := measureLatency(region.Servers.Meta[0].IP, maxLatency)
			results <- regionResult{region: region, latency: latency, err: err}
		}(r)
	}

	var best Region
	var bestLatency time.Duration
	bestSet := false

	for i := 0; i < len(pfRegions); i++ {
		res := <-results
		if res.err != nil {
			rs.logger.Debug("region unreachable",
				"region", res.region.ID,
				"name", res.region.Name,
				"error", res.err)
			continue
		}
		if !bestSet || res.latency < bestLatency {
			best = res.region
			bestLatency = res.latency
			bestSet = true
		}
		rs.logger.Info("region latency",
			"region", res.region.ID,
			"name", res.region.Name,
			"latency", res.latency)
	}

	if !bestSet {
		return nil, fmt.Errorf("no region responded within latency threshold")
	}

	rs.logger.Info("selected region",
		"region", best.ID,
		"name", best.Name,
		"latency", bestLatency,
		"wg_ip", best.Servers.WG[0].IP)

	return rs.regionToSelected(&best)
}

func (rs *RegionSelector) regionToSelected(r *Region) (*SelectedRegion, error) {
	if len(r.Servers.WG) == 0 || len(r.Servers.Meta) == 0 {
		return nil, fmt.Errorf("region %s has no WG or Meta servers", r.ID)
	}
	return &SelectedRegion{
		Region:       r.ID,
		WGIP:         r.Servers.WG[0].IP,
		WGHostname:   r.Servers.WG[0].CN,
		MetaIP:       r.Servers.Meta[0].IP,
		MetaHostname: r.Servers.Meta[0].CN,
	}, nil
}

// measureLatency measures the TCP connection time to a server IP on port 443.
func measureLatency(serverIP string, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	conn, err := (&net.Dialer{Timeout: timeout}).Dial("tcp", net.JoinHostPort(serverIP, "443"))
	if err != nil {
		return 0, err
	}
	conn.Close()
	return time.Since(start), nil
}