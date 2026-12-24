package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	lanClientActiveWindow  = 5 * time.Minute
	telemetryPollInterval  = 5 * time.Second
	telemetryMinRefreshGap = 1 * time.Second
	telemetryHTTPTimeout   = 4 * time.Second
	lanInterfaceCacheTTL   = 5 * time.Second
)

var (
	ipv4Pattern = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	ipv6Bracket = regexp.MustCompile(`\[([0-9a-fA-F:]+)\]:\d+`)
	// Match genuine iOS/iPadOS User-Agents without false-matching macOS CFNetwork apps.
	iosUARegex = regexp.MustCompile(`(?i)\b(iphone|ipad|ipod|crios|fxios|iphone os|cpu os|ios/\d|ios\s+\d)\b`)

	lanNetCacheMu        sync.RWMutex
	lanNetCachedAt       time.Time
	lanNetUsableIPs      []net.IP
	lanNetPrimaryIP      string
	lanNetPrimaryEndp    LANEndpoint
	lanNetHasPrimaryEndp bool
	lanNetEndpoints      []LANEndpoint

	selectedLANIPMu sync.RWMutex
	selectedLANIP   string // empty = automatic
)

// LANEndpoint describes a usable host IPv4 LAN address with its interface and real CIDR subnet.
type LANEndpoint struct {
	Interface   string `json:"interface"`
	Kind        string `json:"kind"` // "wifi", "ethernet", "lan", "vpn"
	IP          string `json:"ip"`
	CIDR        string `json:"cidr"`
	Subnet      string `json:"subnet"`
	Virtual     bool   `json:"virtual"`
	Recommended bool   `json:"recommended,omitempty"`
}

func setPreferredLANIP(ip string) error {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		selectedLANIPMu.Lock()
		selectedLANIP = ""
		selectedLANIPMu.Unlock()
		return nil
	}
	for _, ep := range listLANEndpoints() {
		if ep.IP == trimmed {
			selectedLANIPMu.Lock()
			selectedLANIP = trimmed
			selectedLANIPMu.Unlock()
			return nil
		}
	}
	return fmt.Errorf("address %q is not an active local LAN interface", trimmed)
}

func getPreferredLANIP() string {
	selectedLANIPMu.RLock()
	defer selectedLANIPMu.RUnlock()
	return selectedLANIP
}

// listLANEndpoints returns all usable non-loopback IPv4 interfaces ranked for phone setup,
// boosting any non-virtual subnet that contains a connected online Android device's WiFiIP.
func listLANEndpoints() []LANEndpoint {
	_, _, primaryEndp, hasPrimary, raw := getCachedLANNetworkDetails()
	if len(raw) == 0 {
		return nil
	}
	out := make([]LANEndpoint, len(raw))
	copy(out, raw)

	// Collect connected Android Wi-Fi IPs to boost a matching host subnet when multiple NICs exist.
	androidDevs, _, _ := appDeviceRegistry.GetAndroidDevices()
	var androidWiFiIPs []string
	for _, ad := range androidDevs {
		if ad.Online() && ad.WiFiIP != "" {
			androidWiFiIPs = append(androidWiFiIPs, ad.WiFiIP)
		}
	}

	bestIdx := -1
	bestScore := -100000
	for i := range out {
		ep := &out[i]
		score := scoreLANInterface(ep.Interface, net.ParseIP(ep.IP).To4())
		if hasPrimary && ep.IP == primaryEndp.IP && !ep.Virtual {
			score += 25
		}
		if !ep.Virtual && ep.Subnet != "" {
			for _, aip := range androidWiFiIPs {
				if isIPInCIDR(aip, ep.Subnet) {
					score += 40
					break
				}
			}
		}
		if !ep.Virtual && score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		out[bestIdx].Recommended = true
		if bestIdx > 0 {
			rec := out[bestIdx]
			copy(out[1:bestIdx+1], out[0:bestIdx])
			out[0] = rec
		}
	}
	return out
}

// detectEffectiveLANEndpoint returns the user-selected LAN endpoint if still active,
// otherwise the top-ranked automatic LAN endpoint.
func detectEffectiveLANEndpoint() (endp LANEndpoint, ok bool, manual bool) {
	endpoints := listLANEndpoints()
	pref := getPreferredLANIP()
	if pref != "" {
		for _, ep := range endpoints {
			if ep.IP == pref {
				return ep, true, true
			}
		}
	}
	if len(endpoints) > 0 {
		return endpoints[0], true, false
	}
	pe, has := detectPrimaryLANEndpoint()
	return pe, has, false
}

// resolveRequestLocalLANIP extracts the local host IPv4 address a mobile HTTP request
// actually connected to (via http.LocalAddrContextKey), validated against live host
// interfaces so untrusted Host headers are never reflected.
func resolveRequestLocalLANIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || localAddr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(localAddr.String()))
	if err != nil {
		host = strings.TrimSpace(localAddr.String())
	}
	host = strings.TrimPrefix(strings.Trim(host, "[]"), "::ffff:")
	if host == "" || isLoopbackIPString(host) {
		return ""
	}
	parsed := net.ParseIP(host)
	if parsed == nil {
		return ""
	}
	v4 := parsed.To4()
	if v4 == nil {
		return ""
	}
	for _, local := range listAllUsableLANIPs() {
		if local.Equal(v4) {
			return v4.String()
		}
	}
	return ""
}

func getCachedLANNetworkInfo() (usable []net.IP, primary string) {
	usable, primary, _, _, _ = getCachedLANNetworkDetails()
	return usable, primary
}

func getCachedLANNetworkDetails() (usable []net.IP, primary string, primaryEndp LANEndpoint, hasPrimary bool, endpoints []LANEndpoint) {
	lanNetCacheMu.RLock()
	if !lanNetCachedAt.IsZero() && time.Since(lanNetCachedAt) < lanInterfaceCacheTTL {
		outIPs := make([]net.IP, len(lanNetUsableIPs))
		copy(outIPs, lanNetUsableIPs)
		outEndps := make([]LANEndpoint, len(lanNetEndpoints))
		copy(outEndps, lanNetEndpoints)
		p := lanNetPrimaryIP
		pe := lanNetPrimaryEndp
		hp := lanNetHasPrimaryEndp
		lanNetCacheMu.RUnlock()
		return outIPs, p, pe, hp, outEndps
	}
	lanNetCacheMu.RUnlock()

	computedIPs, computedPrimary, computedPE, computedHasPE, computedEndps := scanLANNetworkInterfaces()
	lanNetCacheMu.Lock()
	lanNetUsableIPs = computedIPs
	lanNetPrimaryIP = computedPrimary
	lanNetPrimaryEndp = computedPE
	lanNetHasPrimaryEndp = computedHasPE
	lanNetEndpoints = computedEndps
	lanNetCachedAt = time.Now()
	outIPs := make([]net.IP, len(computedIPs))
	copy(outIPs, computedIPs)
	outEndps := make([]LANEndpoint, len(computedEndps))
	copy(outEndps, computedEndps)
	lanNetCacheMu.Unlock()
	return outIPs, computedPrimary, computedPE, computedHasPE, outEndps
}

// detectPrimaryLANEndpoint returns the host's best non-loopback IPv4 LAN endpoint including CIDR subnet.
func detectPrimaryLANEndpoint() (LANEndpoint, bool) {
	_, _, pe, ok, _ := getCachedLANNetworkDetails()
	return pe, ok
}

// isIPInCIDR reports whether ipStr falls inside cidrStr (e.g. "192.168.1.0/24" or "10.0.0.0/23").
func isIPInCIDR(ipStr, cidrStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidrStr))
	if err != nil || ipNet == nil {
		return false
	}
	return ipNet.Contains(ip)
}

func classifyLANInterfaceKind(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if isVirtualOrVPNInterface(lower) {
		return "vpn"
	}
	if strings.Contains(lower, "wi-fi") || strings.Contains(lower, "wifi") || strings.HasPrefix(lower, "wlan") {
		return "wifi"
	}
	if strings.Contains(lower, "ethernet") || strings.HasPrefix(lower, "eth") || strings.HasPrefix(lower, "local area connection") {
		return "ethernet"
	}
	return "lan"
}

// listAllUsableLANIPs returns all up, non-loopback, non-link-local IPv4 addresses on this host (5s cached).
func listAllUsableLANIPs() []net.IP {
	ips, _ := getCachedLANNetworkInfo()
	return ips
}

// isHostOwnIP reports whether ip belongs to this host (loopback or any local LAN interface).
// When a phone already has its proxy enabled and loads http://<LAN_IP>:8897/setup, the request
// hairpins through local mitmproxy and arrives at the setup server with the host's own LAN IP.
func isHostOwnIP(ip string) bool {
	trimmed := strings.TrimPrefix(strings.Trim(strings.TrimSpace(ip), "[]"), "::ffff:")
	if trimmed == "" || isLoopbackIPString(trimmed) {
		return true
	}
	parsed := net.ParseIP(trimmed)
	if parsed == nil {
		return false
	}
	if v4 := parsed.To4(); v4 != nil {
		parsed = v4
	}
	for _, local := range listAllUsableLANIPs() {
		if local.Equal(parsed) {
			return true
		}
	}
	return false
}

// detectPrimaryLANIP returns the host's effective non-loopback private IPv4 address (5s cached)
// for physical phones on the same Wi-Fi/LAN to connect to, honoring any explicit interface pick.
func detectPrimaryLANIP() string {
	if ep, ok, _ := detectEffectiveLANEndpoint(); ok && ep.IP != "" {
		return ep.IP
	}
	_, primary := getCachedLANNetworkInfo()
	return primary
}

func scanLANNetworkInterfaces() ([]net.IP, string, LANEndpoint, bool, []LANEndpoint) {
	type candidate struct {
		endp  LANEndpoint
		score int
	}

	ifaces, err := net.Interfaces()
	var usable []net.IP
	var candidates []candidate
	ipToEndp := map[string]LANEndpoint{}
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, aErr := iface.Addrs()
			if aErr != nil {
				continue
			}
			for _, addr := range addrs {
				ip, mask := extractIPAndMaskFromAddr(addr)
				if !isUsableLANIPv4(ip) {
					continue
				}
				v4 := ip.To4()
				usable = append(usable, v4)
				ipStr := v4.String()
				cidrStr := ""
				subnetStr := ""
				if mask != nil {
					ones, bits := mask.Size()
					if bits == 32 && ones > 0 && ones <= 32 {
						cidrStr = fmt.Sprintf("%s/%d", ipStr, ones)
						subnetIP := v4.Mask(mask)
						subnetStr = fmt.Sprintf("%s/%d", subnetIP.String(), ones)
					}
				}
				endp := LANEndpoint{
					Interface: iface.Name,
					Kind:      classifyLANInterfaceKind(iface.Name),
					IP:        ipStr,
					CIDR:      cidrStr,
					Subnet:    subnetStr,
					Virtual:   isVirtualOrVPNInterface(iface.Name),
				}
				ipToEndp[ipStr] = endp
				candidates = append(candidates, candidate{
					endp:  endp,
					score: scoreLANInterface(iface.Name, v4),
				})
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].endp.IP < candidates[j].endp.IP
	})
	endpoints := make([]LANEndpoint, 0, len(candidates))
	for _, c := range candidates {
		endpoints = append(endpoints, c.endp)
	}

	// Fast path: ask the kernel which source IPv4 it would use for outbound traffic
	// (UDP dial does not send packets), but only accept it directly if its interface
	// is NOT a virtual/VPN tunnel adapter.
	for _, target := range []string{"1.1.1.1:80", "8.8.8.8:80"} {
		conn, dErr := net.DialTimeout("udp4", target, 250*time.Millisecond)
		if dErr != nil {
			continue
		}
		localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if ok && localAddr != nil && isUsableLANIPv4(localAddr.IP) {
			ipStr := localAddr.IP.To4().String()
			endp, found := ipToEndp[ipStr]
			if !found {
				endp = LANEndpoint{IP: ipStr, Kind: "lan"}
			}
			if !endp.Virtual {
				return usable, ipStr, endp, true, endpoints
			}
			break
		}
	}

	if len(candidates) == 0 {
		return usable, "", LANEndpoint{}, false, endpoints
	}
	return usable, candidates[0].endp.IP, candidates[0].endp, true, endpoints
}

func extractIPAndMaskFromAddr(addr net.Addr) (net.IP, net.IPMask) {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP, v.Mask
	case *net.IPAddr:
		return v.IP, nil
	default:
		return nil, nil
	}
}

func extractIPFromAddr(addr net.Addr) net.IP {
	ip, _ := extractIPAndMaskFromAddr(addr)
	return ip
}

func isUsableLANIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsUnspecified() {
		return false
	}
	return true
}

func isVirtualOrVPNInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if lower == "lo" || strings.HasPrefix(lower, "lo0") {
		return true
	}
	prefixes := []string{
		"utun", "awdl", "llw", "docker", "br-", "veth", "vmnet", "vbox",
		"tailscale", "wg", "bridge", "ap1", "tun", "tap", "zerotier", "feth", "anpi",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	substrs := []string{"vethernet", "vmware", "virtualbox", "hyper-v", "wsl", "wireguard", "tailscale", "zerotier", "loopback"}
	for _, s := range substrs {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

func scoreLANInterface(name string, ip net.IP) int {
	score := 0
	lower := strings.ToLower(strings.TrimSpace(name))
	if ip.IsPrivate() {
		score += 100
		if ip[0] == 192 && ip[1] == 168 {
			score += 20
		} else if ip[0] == 10 {
			score += 10
		}
	}
	if strings.HasPrefix(lower, "en") || strings.HasPrefix(lower, "wi-fi") || strings.HasPrefix(lower, "wifi") ||
		strings.HasPrefix(lower, "wlan") || strings.HasPrefix(lower, "eth") || strings.HasPrefix(lower, "ethernet") ||
		strings.HasPrefix(lower, "local area connection") {
		score += 30
	}
	if isVirtualOrVPNInterface(lower) {
		score -= 100
	}
	return score
}

func formatLANProxyAddress(lanIP string) string {
	if lanIP == "" {
		return fmt.Sprintf("<LAN IP>:%s", proxyPort)
	}
	return net.JoinHostPort(lanIP, proxyPort)
}

// mitmwebFlowEntry captures the subset of mitmweb's GET /flows JSON needed for live client telemetry.
type mitmwebFlowEntry struct {
	ID         string  `json:"id"`
	Type       string  `json:"type"`
	Timestamp  float64 `json:"timestamp_created"`
	ClientConn struct {
		Peername       []any   `json:"peername"`
		TLS            bool    `json:"tls"`
		TLSEstablished bool    `json:"tls_established"`
		TimestampStart float64 `json:"timestamp_start"`
		Error          *string `json:"error"`
	} `json:"client_conn"`
	Request *struct {
		Method         string     `json:"method"`
		Scheme         string     `json:"scheme"`
		Host           string     `json:"host"`
		Port           int        `json:"port"`
		Path           string     `json:"path"`
		Headers        [][]string `json:"headers"`
		TimestampStart float64    `json:"timestamp_start"`
		TimestampEnd   float64    `json:"timestamp_end"`
	} `json:"request"`
	Response *struct {
		StatusCode   int     `json:"status_code"`
		TimestampEnd float64 `json:"timestamp_end"`
	} `json:"response"`
	Error *struct {
		Msg       string  `json:"msg"`
		Timestamp float64 `json:"timestamp"`
	} `json:"error"`
}

// mitmwebEventEntry captures mitmweb's GET /events JSON entries (including TLS handshake failures).
type mitmwebEventEntry struct {
	ID      any    `json:"id"`
	Message string `json:"message"`
	Level   string `json:"level"`
}

func (e mitmwebEventEntry) idKey() string {
	if e.ID != nil {
		return fmt.Sprintf("%v|%s", e.ID, e.Message)
	}
	return e.Message
}

// ProbeObservation records a live probe request observed inside mitmweb /flows.
type ProbeObservation struct {
	Token    string    `json:"token"`
	ClientIP string    `json:"client_ip"`
	Observed time.Time `json:"observed"`
	HTTPS    bool      `json:"https"`
}

// LANClientStatus summarizes live traffic and TLS health for a connected mobile/LAN client.
type LANClientStatus struct {
	IP              string    `json:"ip"`
	PlatformHint    string    `json:"platform_hint"` // "ios", "android", ""
	USBReverse      bool      `json:"usb_reverse,omitempty"`
	LastSeen        time.Time `json:"last_seen"`
	LastHTTPSOK     time.Time `json:"last_https_ok,omitempty"`
	LastTLSError    time.Time `json:"last_tls_error,omitempty"`
	LastTLSErrorMsg string    `json:"last_tls_error_msg,omitempty"`
	FlowCount       int       `json:"flow_count"`
	HTTPSFlowCount  int       `json:"https_flow_count"`
	TLSErrorCount   int       `json:"tls_error_count"`
	State           string    `json:"state"` // "https_ok", "https_untrusted", "http_only"
}

func (c LANClientStatus) IsRecent(now time.Time) bool {
	if c.LastSeen.IsZero() {
		return false
	}
	return now.Sub(c.LastSeen) <= lanClientActiveWindow
}

func (c LANClientStatus) DisplayLabel(now time.Time) string {
	prefix := c.IP
	if c.USBReverse {
		prefix = "USB Android (127.0.0.1)"
	} else if c.PlatformHint == "ios" {
		prefix = c.IP + " (iOS)"
	} else if c.PlatformHint == "android" {
		prefix = c.IP + " (Android)"
	}
	age := formatRelativeAge(c.LastSeen, now)
	switch c.State {
	case "https_ok":
		return fmt.Sprintf("%s · HTTPS ✓ (%s)", prefix, age)
	case "https_untrusted":
		return fmt.Sprintf("%s · ⚠ HTTPS Untrusted", prefix)
	default:
		return fmt.Sprintf("%s · HTTP only (%s)", prefix, age)
	}
}

func formatRelativeAge(t, now time.Time) string {
	if t.IsZero() {
		return "just now"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < 5*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
}

// GetFlows streams mitmweb's GET /flows JSON array element-by-element so large captures
// never suffer mid-JSON truncation failures.
func (c *mitmwebClient) GetFlows(ctx context.Context) ([]mitmwebFlowEntry, error) {
	httpClient, xsrf, err := c.authenticatedSession(ctx)
	if err != nil {
		return nil, err
	}
	return c.getFlowsWithSession(ctx, httpClient, xsrf)
}

func (c *mitmwebClient) getFlowsWithSession(ctx context.Context, httpClient *http.Client, xsrf string) ([]mitmwebFlowEntry, error) {
	resp, err := c.doAuthenticatedGET(ctx, httpClient, xsrf, "/flows")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	dec := json.NewDecoder(resp.Body)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse /flows JSON open token: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("parse /flows JSON: expected array")
	}

	const maxRetainedFlows = 4000
	var flows []mitmwebFlowEntry
	for dec.More() {
		var entry mitmwebFlowEntry
		if err := dec.Decode(&entry); err != nil {
			return nil, fmt.Errorf("parse /flows JSON entry: %w", err)
		}
		if len(flows) < maxRetainedFlows {
			flows = append(flows, entry)
		} else {
			// Keep the newest entries in ring-like fashion when captures are huge.
			copy(flows, flows[1:])
			flows[len(flows)-1] = entry
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return flows, nil
}

// GetEvents streams mitmweb's GET /events JSON array.
func (c *mitmwebClient) GetEvents(ctx context.Context) ([]mitmwebEventEntry, error) {
	httpClient, xsrf, err := c.authenticatedSession(ctx)
	if err != nil {
		return nil, err
	}
	return c.getEventsWithSession(ctx, httpClient, xsrf)
}

func (c *mitmwebClient) getEventsWithSession(ctx context.Context, httpClient *http.Client, xsrf string) ([]mitmwebEventEntry, error) {
	resp, err := c.doAuthenticatedGET(ctx, httpClient, xsrf, "/events")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	dec := json.NewDecoder(resp.Body)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse /events JSON open token: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("parse /events JSON: expected array")
	}

	const maxRetainedEvents = 1000
	var events []mitmwebEventEntry
	for dec.More() {
		var entry mitmwebEventEntry
		if err := dec.Decode(&entry); err != nil {
			return nil, fmt.Errorf("parse /events JSON entry: %w", err)
		}
		if len(events) < maxRetainedEvents {
			events = append(events, entry)
		} else {
			copy(events, events[1:])
			events[len(events)-1] = entry
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return events, nil
}

type mitmwebHTTPStatusError struct {
	Path       string
	StatusCode int
}

func (e *mitmwebHTTPStatusError) Error() string {
	return fmt.Sprintf("mitmweb GET %s returned HTTP %d", e.Path, e.StatusCode)
}

func (c *mitmwebClient) doAuthenticatedGET(ctx context.Context, httpClient *http.Client, xsrf, path string) (*http.Response, error) {
	origin := strings.TrimRight(c.baseURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build GET %s request: %w", path, err)
	}
	if c.password != "" {
		req.Header.Set("Authorization", "Bearer "+c.password)
	}
	if xsrf != "" {
		req.Header.Set("X-XSRFToken", xsrf)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", origin+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s failed: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, &mitmwebHTTPStatusError{Path: path, StatusCode: resp.StatusCode}
	}
	return resp, nil
}

type MobileTelemetrySnapshot struct {
	UpdatedAt        time.Time
	Available        bool
	Clients          []LANClientStatus
	ProbeTokens      map[string]ProbeObservation
	SessionProbes    map[string]ProbeObservation
	SessionClientIPs map[string]string
}

func extractPeerIP(peername []any) string {
	if len(peername) == 0 {
		return ""
	}
	raw, ok := peername[0].(string)
	if !ok {
		return ""
	}
	ip := strings.TrimSpace(raw)
	ip = strings.Trim(ip, "[]")
	ip = strings.TrimPrefix(ip, "::ffff:")
	return ip
}

func isLoopbackIPString(ip string) bool {
	trimmed := strings.Trim(strings.TrimSpace(ip), "[]")
	if trimmed == "" {
		return true
	}
	parsed := net.ParseIP(trimmed)
	if parsed == nil {
		return strings.EqualFold(trimmed, "localhost")
	}
	return parsed.IsLoopback()
}

func detectPlatformHintFromHeaders(headers [][]string) string {
	for _, h := range headers {
		if len(h) < 2 {
			continue
		}
		if !strings.EqualFold(h[0], "user-agent") {
			continue
		}
		return detectPlatformFromUserAgent(h[1])
	}
	return ""
}

func detectPlatformFromUserAgent(ua string) string {
	lower := strings.ToLower(ua)
	switch {
	case iosUARegex.MatchString(ua):
		return "ios"
	case strings.Contains(lower, "android") ||
		strings.Contains(lower, "dalvik") ||
		strings.Contains(lower, "okhttp"):
		return "android"
	default:
		return ""
	}
}

func extractQueryParamFromPath(rawPath, key string) string {
	if !strings.Contains(rawPath, key+"=") {
		return ""
	}
	// Strip fragment before query parsing.
	if hashIdx := strings.Index(rawPath, "#"); hashIdx >= 0 {
		rawPath = rawPath[:hashIdx]
	}
	qIdx := strings.Index(rawPath, "?")
	if qIdx < 0 {
		return ""
	}
	parsed, err := url.ParseQuery(rawPath[qIdx+1:])
	if err != nil {
		return ""
	}
	return strings.TrimSpace(parsed.Get(key))
}

func extractProbeTokenFromPath(rawPath string) string {
	return extractQueryParamFromPath(rawPath, "mc_probe")
}

func extractSessionIDFromFlowPath(rawPath string) string {
	if sid := extractQueryParamFromPath(rawPath, "mc_sid"); isValidSessionID(sid) {
		return sid
	}
	if strings.HasPrefix(rawPath, "/api/ping?") || strings.HasPrefix(rawPath, "/api/status?") || strings.HasPrefix(rawPath, "/setup?") {
		if sid := extractQueryParamFromPath(rawPath, "sid"); isValidSessionID(sid) {
			return sid
		}
	}
	return ""
}

func parseEventTLSFailure(msg string, allowLoopback bool) (clientIP string, reason string, ok bool) {
	lower := strings.ToLower(msg)
	isTLSFail := strings.Contains(lower, "client tls handshake failed") ||
		strings.Contains(lower, "does not trust the proxy's certificate") ||
		strings.Contains(lower, "certificate unknown") ||
		strings.Contains(lower, "unknown ca")
	if !isTLSFail {
		return "", "", false
	}

	var ip string
	if m := ipv6Bracket.FindStringSubmatch(msg); len(m) >= 2 {
		ip = strings.TrimPrefix(strings.TrimSpace(m[1]), "::ffff:")
	} else if m := ipv4Pattern.FindStringSubmatch(msg); len(m) >= 2 {
		ip = strings.TrimSpace(m[1])
	}
	if ip == "" {
		return "", "", false
	}
	if isLoopbackIPString(ip) && !allowLoopback {
		return "", "", false
	}
	return ip, strings.TrimSpace(msg), true
}

func unixSecondsToTime(ts float64, fallback time.Time) time.Time {
	if ts <= 0 || math.IsNaN(ts) || math.IsInf(ts, 0) {
		return fallback
	}
	sec := int64(ts)
	nsec := int64((ts - float64(sec)) * 1e9)
	return time.Unix(sec, nsec)
}

func flowActivityTimestamp(f mitmwebFlowEntry, fallback time.Time) time.Time {
	best := time.Time{}
	candidates := []float64{f.Timestamp, f.ClientConn.TimestampStart}
	if f.Request != nil {
		candidates = append(candidates, f.Request.TimestampStart, f.Request.TimestampEnd)
	}
	if f.Response != nil {
		candidates = append(candidates, f.Response.TimestampEnd)
	}
	if f.Error != nil {
		candidates = append(candidates, f.Error.Timestamp)
	}
	for _, ts := range candidates {
		t := unixSecondsToTime(ts, time.Time{})
		if t.After(best) {
			best = t
		}
	}
	if best.IsZero() {
		return fallback
	}
	return best
}

func isLocalControllerServiceTarget(host string, port int) bool {
	if !isLoopbackIPString(host) || port <= 0 {
		return false
	}
	httpPort, tlsPort := appMobileSetupServer.BoundPorts()
	if (httpPort > 0 && port == httpPort) || (tlsPort > 0 && port == tlsPort) {
		return true
	}
	if defHTTP, err := strconv.Atoi(setupHTTPPort); err == nil && port == defHTTP {
		return true
	}
	if defTLS, err := strconv.Atoi(setupTLSProbePort); err == nil && port == defTLS {
		return true
	}
	if defWeb, err := strconv.Atoi(webUIPort); err == nil && port == defWeb {
		return true
	}
	return false
}

func isTLSFailureText(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "client tls handshake failed") ||
		strings.Contains(lower, "does not trust the proxy's certificate") ||
		strings.Contains(lower, "certificate unknown") ||
		strings.Contains(lower, "unknown ca") ||
		strings.Contains(lower, "tls handshake")
}

// summarizeLANClients correlates mitmweb /flows and /events into per-client live status
// plus observed active setup probe tokens.
// Loopback Android traffic is only attributed to physical USB reverse when hasUSBAndroidProxy
// is true (preventing Android Emulator 10.0.2.2 traffic from masquerading as a physical phone),
// and ambiguous loopback /events TLS errors are suppressed when hostProxyEnabled is true so
// host pinned-cert noise never flags the Android phone as untrusted.
func summarizeLANClients(
	flows []mitmwebFlowEntry,
	events []mitmwebEventEntry,
	now time.Time,
	eventFirstSeen map[string]time.Time,
	hasUSBAndroidProxy bool,
	hostProxyEnabled bool,
) ([]LANClientStatus, map[string]ProbeObservation, map[string]ProbeObservation, map[string]string) {
	byKey := map[string]*LANClientStatus{}
	probes := map[string]ProbeObservation{}
	sessionProbes := map[string]ProbeObservation{}
	sessionClientIPs := map[string]string{}

	getOrCreate := func(key, ip string, usbReverse bool) *LANClientStatus {
		if existing, ok := byKey[key]; ok {
			return existing
		}
		st := &LANClientStatus{
			IP:         ip,
			USBReverse: usbReverse,
		}
		byKey[key] = st
		return st
	}

	recordProbe := func(dst map[string]ProbeObservation, key string, obs ProbeObservation) {
		if prev, exists := dst[key]; !exists || (obs.HTTPS && !prev.HTTPS) || obs.Observed.After(prev.Observed) {
			dst[key] = obs
		}
	}

	for _, f := range flows {
		ip := extractPeerIP(f.ClientConn.Peername)
		if ip == "" {
			continue
		}
		ts := flowActivityTimestamp(f, now)

		var uaPlatform string
		var isHTTPS bool
		var localServiceTarget bool
		if f.Request != nil {
			uaPlatform = detectPlatformHintFromHeaders(f.Request.Headers)
			isHTTPS = strings.EqualFold(f.Request.Scheme, "https")
			localServiceTarget = isLocalControllerServiceTarget(f.Request.Host, f.Request.Port)
			flowSID := extractSessionIDFromFlowPath(f.Request.Path)
			if flowSID != "" && !isLoopbackIPString(ip) {
				sessionClientIPs[flowSID] = ip
			}
			if tok := extractProbeTokenFromPath(f.Request.Path); tok != "" {
				obs := ProbeObservation{
					Token:    tok,
					ClientIP: ip,
					Observed: ts,
					HTTPS:    isHTTPS || f.ClientConn.TLSEstablished,
				}
				recordProbe(probes, tok, obs)
				if flowSID != "" {
					recordProbe(sessionProbes, flowSID, obs)
				}
			}
		}

		loopback := isLoopbackIPString(ip)
		if loopback {
			if !hasUSBAndroidProxy || uaPlatform != "android" || localServiceTarget {
				continue
			}
		}

		key := ip
		usbReverse := false
		if loopback {
			key = "usb-android-loopback"
			usbReverse = true
		}

		st := getOrCreate(key, ip, usbReverse)
		st.FlowCount++
		if ts.After(st.LastSeen) {
			st.LastSeen = ts
		}
		if st.PlatformHint == "" && uaPlatform != "" {
			st.PlatformHint = uaPlatform
		}
		if f.ClientConn.TLSEstablished || (isHTTPS && f.Error == nil && f.ClientConn.Error == nil) {
			st.HTTPSFlowCount++
			if ts.After(st.LastHTTPSOK) {
				st.LastHTTPSOK = ts
			}
		} else if f.ClientConn.Error != nil && isTLSFailureText(*f.ClientConn.Error) {
			st.TLSErrorCount++
			st.LastTLSErrorMsg = strings.TrimSpace(*f.ClientConn.Error)
			if ts.After(st.LastTLSError) {
				st.LastTLSError = ts
			}
		}
	}

	// Process TLS handshake failure events from GET /events using stable first-seen timestamps.
	// Suppress ambiguous loopback /events when host system proxy is also active so host
	// pinned-cert apps never produce false "HTTPS Untrusted" warnings on USB Android devices.
	allowLoopbackEventTLS := hasUSBAndroidProxy && !hostProxyEnabled
	for _, ev := range events {
		ip, reason, ok := parseEventTLSFailure(ev.Message, allowLoopbackEventTLS)
		if !ok {
			continue
		}
		evTime := now
		if eventFirstSeen != nil {
			ek := ev.idKey()
			if seen, exists := eventFirstSeen[ek]; exists {
				evTime = seen
			} else {
				eventFirstSeen[ek] = now
			}
		}

		key := ip
		usbReverse := false
		if isLoopbackIPString(ip) {
			key = "usb-android-loopback"
			usbReverse = true
		}
		st := getOrCreate(key, ip, usbReverse)
		if usbReverse && st.PlatformHint == "" {
			st.PlatformHint = "android"
		}
		st.TLSErrorCount++
		st.LastTLSErrorMsg = reason
		if evTime.After(st.LastTLSError) {
			st.LastTLSError = evTime
		}
		if evTime.After(st.LastSeen) {
			st.LastSeen = evTime
		}
	}

	clients := make([]LANClientStatus, 0, len(byKey))
	for _, st := range byKey {
		switch {
		case st.HTTPSFlowCount > 0 && (st.LastTLSError.IsZero() || !st.LastTLSError.After(st.LastHTTPSOK.Add(15*time.Second))):
			// Prefer https_ok when HTTPS flows are succeeding (avoids false alarms
			// from a single SSL-pinned background SDK).
			st.State = "https_ok"
		case st.TLSErrorCount > 0:
			st.State = "https_untrusted"
		default:
			st.State = "http_only"
		}
		clients = append(clients, *st)
	}

	sort.Slice(clients, func(i, j int) bool {
		if !clients[i].LastSeen.Equal(clients[j].LastSeen) {
			return clients[i].LastSeen.After(clients[j].LastSeen)
		}
		return clients[i].IP < clients[j].IP
	})
	return clients, probes, sessionProbes, sessionClientIPs
}

type mobileTelemetryCache struct {
	refreshMu      sync.Mutex // Serializes /flows + /events refreshes (single-flight)
	mu             sync.RWMutex
	snapshot       MobileTelemetrySnapshot
	eventFirstSeen map[string]time.Time
	httpClient     *http.Client
	xsrf           string
	sessionBaseURL string
}

var (
	appMobileTelemetry = &mobileTelemetryCache{
		snapshot: MobileTelemetrySnapshot{
			ProbeTokens:      map[string]ProbeObservation{},
			SessionProbes:    map[string]ProbeObservation{},
			SessionClientIPs: map[string]string{},
		},
		eventFirstSeen: map[string]time.Time{},
	}
	appMobileTelemetryPoller = newAsyncPoller()
)

func startMobileTelemetryPoller() {
	appMobileTelemetryPoller.Start(telemetryPollInterval, true, func(ctx context.Context, _ uint64) {
		_, webCompat := selectedProfileCompatibility()
		if !isWebUIAvailable() || !webCompat {
			appMobileTelemetry.clear()
			return
		}
		reqCtx, reqCancel := context.WithTimeout(ctx, telemetryHTTPTimeout)
		_ = appMobileTelemetry.refresh(reqCtx, defaultMitmwebClient(), false)
		reqCancel()
	})
}

func stopMobileTelemetryPoller() {
	appMobileTelemetryPoller.Stop()
}

func triggerMobileTelemetryRefresh() {
	appMobileTelemetryPoller.Trigger()
}

func (c *mobileTelemetryCache) clear() {
	c.mu.Lock()
	c.snapshot = MobileTelemetrySnapshot{
		ProbeTokens:      map[string]ProbeObservation{},
		SessionProbes:    map[string]ProbeObservation{},
		SessionClientIPs: map[string]string{},
	}
	c.eventFirstSeen = map[string]time.Time{}
	c.httpClient = nil
	c.xsrf = ""
	c.mu.Unlock()
	appDeviceRegistry.ClearTelemetry()
}

func (c *mobileTelemetryCache) getSnapshot() MobileTelemetrySnapshot {
	return appDeviceRegistry.GetTelemetry()
}

func (c *mobileTelemetryCache) ensureSession(ctx context.Context, client *mitmwebClient) (*http.Client, string, error) {
	c.mu.RLock()
	hc := c.httpClient
	xsrf := c.xsrf
	base := c.sessionBaseURL
	c.mu.RUnlock()
	if hc != nil && base == client.baseURL {
		return hc, xsrf, nil
	}

	cClient := *client
	cClient.timeout = telemetryHTTPTimeout
	hc, xsrf, err := cClient.authenticatedSession(ctx)
	if err != nil {
		return nil, "", err
	}
	c.mu.Lock()
	c.httpClient = hc
	c.xsrf = xsrf
	c.sessionBaseURL = client.baseURL
	c.mu.Unlock()
	return hc, xsrf, nil
}

func (c *mobileTelemetryCache) invalidateSession() {
	c.mu.Lock()
	c.httpClient = nil
	c.xsrf = ""
	c.mu.Unlock()
}

func (c *mobileTelemetryCache) refresh(ctx context.Context, client *mitmwebClient, force bool) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	c.mu.RLock()
	last := c.snapshot.UpdatedAt
	c.mu.RUnlock()
	if !force && !last.IsZero() && time.Since(last) < telemetryMinRefreshGap {
		return nil
	}

	cClient := *client
	cClient.timeout = telemetryHTTPTimeout

	hc, xsrf, err := c.ensureSession(ctx, &cClient)
	if err != nil {
		c.markUnavailable()
		logDiagOnce("mobile-telemetry-flows", "WARN", "mobile", "Unable to authenticate mitmweb for LAN client telemetry: %v", err)
		return err
	}

	flows, err := cClient.getFlowsWithSession(ctx, hc, xsrf)
	if err != nil {
		// Retry once with a fresh session in case mitmweb restarted and rotated cookies.
		c.invalidateSession()
		hc, xsrf, err = c.ensureSession(ctx, &cClient)
		if err == nil {
			flows, err = cClient.getFlowsWithSession(ctx, hc, xsrf)
		}
		if err != nil {
			c.markUnavailable()
			logDiagOnce("mobile-telemetry-flows", "WARN", "mobile", "Unable to query mitmweb /flows for LAN client telemetry: %v", err)
			return err
		}
	}
	clearDiagOnce("mobile-telemetry-flows")

	events, evErr := cClient.getEventsWithSession(ctx, hc, xsrf)
	if evErr != nil {
		logDiagOnce("mobile-telemetry-events", "WARN", "mobile", "Unable to query mitmweb /events for TLS diagnostics: %v", evErr)
	} else {
		clearDiagOnce("mobile-telemetry-events")
	}

	now := time.Now()
	hasUSBAndroid := hasAnyPhysicalAndroidUSBProxy()
	hostProxyEnabled := false
	if hasUSBAndroid {
		hostProxyEnabled = isProxyEnabled()
	}

	c.mu.Lock()
	if c.eventFirstSeen == nil {
		c.eventFirstSeen = map[string]time.Time{}
	}
	clients, probes, sessionProbes, sessionIPs := summarizeLANClients(flows, events, now, c.eventFirstSeen, hasUSBAndroid, hostProxyEnabled)
	// Prune aged eventFirstSeen entries not present in the current /events window.
	if len(c.eventFirstSeen) > 512 {
		activeIDs := make(map[string]bool, len(events))
		for _, ev := range events {
			activeIDs[ev.idKey()] = true
		}
		for id := range c.eventFirstSeen {
			if !activeIDs[id] {
				delete(c.eventFirstSeen, id)
			}
		}
	}
	snap := MobileTelemetrySnapshot{
		UpdatedAt:        now,
		Available:        true,
		Clients:          clients,
		ProbeTokens:      probes,
		SessionProbes:    sessionProbes,
		SessionClientIPs: sessionIPs,
	}
	c.snapshot = snap
	c.mu.Unlock()
	appDeviceRegistry.UpdateTelemetry(snap)

	logActiveLANClientsState(clients, now)
	return nil
}

// logActiveLANClientsState logs compact state-only summaries when the set of active
// mobile clients or their TLS health state changes (never on flow-count/age ticks).
func logActiveLANClientsState(clients []LANClientStatus, now time.Time) {
	var active []LANClientStatus
	for _, cl := range clients {
		if cl.IsRecent(now) {
			active = append(active, cl)
		}
	}
	if len(active) == 0 {
		clearDiagOnce("mobile-active-clients")
		return
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].USBReverse != active[j].USBReverse {
			return !active[i].USBReverse
		}
		return active[i].IP < active[j].IP
	})
	level := "INFO"
	parts := make([]string, 0, len(active))
	for _, cl := range active {
		id := cl.IP
		if cl.USBReverse {
			id = "usb-android"
		}
		plat := cl.PlatformHint
		if plat == "" {
			plat = "unknown"
		}
		if cl.State == "https_untrusted" {
			level = "WARN"
		}
		parts = append(parts, fmt.Sprintf("%s (%s:%s)", id, plat, cl.State))
	}
	logDiagOnce("mobile-active-clients", level, "mobile", "active mobile client(s): %s", strings.Join(parts, ", "))
}

func (c *mobileTelemetryCache) markUnavailable() {
	c.mu.Lock()
	c.snapshot = MobileTelemetrySnapshot{
		Available:        false,
		ProbeTokens:      map[string]ProbeObservation{},
		SessionProbes:    map[string]ProbeObservation{},
		SessionClientIPs: map[string]string{},
	}
	c.mu.Unlock()
	appDeviceRegistry.ClearTelemetry()
}

func getRecentActiveLANClients(now time.Time) []LANClientStatus {
	snap := appMobileTelemetry.getSnapshot()
	if !snap.Available {
		return nil
	}
	var active []LANClientStatus
	for _, cl := range snap.Clients {
		if cl.IsRecent(now) {
			active = append(active, cl)
		}
	}
	return active
}
