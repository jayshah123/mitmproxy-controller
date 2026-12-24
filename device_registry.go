package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// asyncPoller encapsulates a safe, cancelable, generation-guarded background polling loop
// shared by iOS devicectl, Android adb, and mitmweb telemetry pollers.
type asyncPoller struct {
	mu       sync.Mutex
	started  bool
	gen      uint64
	refreshC chan struct{}
	cancel   context.CancelFunc
	doneC    chan struct{}
}

func newAsyncPoller() *asyncPoller {
	return &asyncPoller{
		refreshC: make(chan struct{}, 2),
	}
}

func (p *asyncPoller) Start(interval time.Duration, runImmediate bool, fn func(ctx context.Context, gen uint64)) {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	doneC := make(chan struct{})
	p.gen++
	gen := p.gen
	p.started = true
	p.cancel = cancel
	p.doneC = doneC
	p.mu.Unlock()

	go func() {
		defer close(doneC)
		if runImmediate {
			fn(ctx, gen)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fn(ctx, gen)
			case <-p.refreshC:
				fn(ctx, gen)
			}
		}
	}()
}

func (p *asyncPoller) Stop() {
	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return
	}
	cancel := p.cancel
	doneC := p.doneC
	p.gen++
	p.started = false
	p.cancel = nil
	p.doneC = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneC != nil {
		<-doneC
	}
}

func (p *asyncPoller) Trigger() {
	select {
	case p.refreshC <- struct{}{}:
	default:
	}
}

func (p *asyncPoller) IsCurrentGen(gen uint64) bool {
	if gen == 0 {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gen == gen
}

type caTrustRecord struct {
	Timestamp time.Time
	SID       string
	Platform  string
}

// SetupSession tracks a single phone's browser onboarding/verification session.
type SetupSession struct {
	SID                    string    `json:"sid"`
	ClientIP               string    `json:"client_ip"`
	Platform               string    `json:"platform"` // "ios" or "android"
	AttemptID              string    `json:"attempt_id,omitempty"`
	LANSeenAt              time.Time `json:"lan_seen_at"`
	CATrustedAt            time.Time `json:"ca_trusted_at"`
	CATrustedNonce         string    `json:"-"`
	ProxyVerifiedAt        time.Time `json:"proxy_verified_at"`
	ProxyHTTPSVerifiedAt   time.Time `json:"proxy_https_verified_at"`
	LastProxyCheckFailedAt time.Time `json:"-"`
}

// DeviceVerification is the authoritative, per-device live verification state
// consumed consistently by both the Desktop/Mobile Setup Portal and the tray menu.
type DeviceVerification struct {
	DeviceID             string `json:"device_id,omitempty"`
	DeviceName           string `json:"device_name,omitempty"`
	SID                  string `json:"sid,omitempty"`
	Platform             string `json:"platform,omitempty"`
	ClientIP             string `json:"client_ip,omitempty"`
	AttemptID            string `json:"attempt_id,omitempty"`
	AttemptMatched       bool   `json:"attempt_matched,omitempty"`
	SetupPageReached     bool   `json:"setup_page_reached"`
	SetupPageLive        bool   `json:"setup_page_live"`
	SetupSeenAgeSec      int    `json:"setup_seen_age_sec,omitempty"`
	LANOK                bool   `json:"lan_ok"`
	CATrusted            bool   `json:"ca_trusted"`
	ProxyOK              bool   `json:"proxy_ok"`
	ProxyHTTPSOK         bool   `json:"proxy_https_ok"`
	TLSError             bool   `json:"tls_error"`
	TLSErrorDetail       string `json:"tls_error_detail,omitempty"`
	AmbiguousMultiDevice bool   `json:"ambiguous_multi_device,omitempty"`
}

// ManagedDevice is the canonical unified record for one physical mobile device,
// reconciling USB discovery (devicectl/adb), live mitmweb telemetry, and setup sessions.
type ManagedDevice struct {
	ID           string                 `json:"id"`
	Platform     string                 `json:"platform"` // "ios", "android", "unknown"
	Name         string                 `json:"name"`
	DisplayName  string                 `json:"display_name"`
	IP           string                 `json:"ip,omitempty"`
	SharedUSB    bool                   `json:"shared_usb,omitempty"`
	IOS          *PhysicalIOSDevice     `json:"ios,omitempty"`
	Android      *PhysicalAndroidDevice `json:"android,omitempty"`
	Traffic      *LANClientStatus       `json:"traffic,omitempty"`
	SessionSID   string                 `json:"session_sid,omitempty"`
	Verification DeviceVerification     `json:"verification"`
	LastActivity time.Time              `json:"last_activity,omitempty"`
}

// RegistrySnapshot is a consistent point-in-time view of all physical devices,
// hardware inventories, and active mobile clients.
type RegistrySnapshot struct {
	Now            time.Time
	Devices        []ManagedDevice
	IOSDevices     []PhysicalIOSDevice
	IOSAvailable   bool
	IOSLastErr     string
	AndroidDevices []PhysicalAndroidDevice
	ADBFound       bool
	AndroidLastErr string
	Telemetry      MobileTelemetrySnapshot
	ActiveClients  []LANClientStatus
	USBProxyCount  int
}

// PhysicalDeviceRegistry is the single source of truth for per-device state across
// USB/CoreDevice discovery, ADB discovery, mitmweb telemetry, and QR setup sessions.
// All fields are synchronized by mu; producers never hold mu across blocking I/O.
type PhysicalDeviceRegistry struct {
	mu sync.RWMutex

	iosDevices []PhysicalIOSDevice
	iosAvail   bool
	iosLastErr string

	androidDevices []PhysicalAndroidDevice
	adbFound       bool
	androidLastErr string

	telemetry MobileTelemetrySnapshot

	sessions            map[string]*SetupSession
	latestSIDByPlatform map[string]string // "ios" -> sid, "android" -> sid
	trustedIPs          map[string]caTrustRecord
}

func newPhysicalDeviceRegistry() *PhysicalDeviceRegistry {
	return &PhysicalDeviceRegistry{
		telemetry: MobileTelemetrySnapshot{
			ProbeTokens:      map[string]ProbeObservation{},
			SessionProbes:    map[string]ProbeObservation{},
			SessionClientIPs: map[string]string{},
		},
		sessions:            map[string]*SetupSession{},
		latestSIDByPlatform: map[string]string{},
		trustedIPs:          map[string]caTrustRecord{},
	}
}

var appDeviceRegistry = newPhysicalDeviceRegistry()

func normalizeDevicePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "ios", "ipados":
		return "ios"
	case "android":
		return "android"
	default:
		return ""
	}
}

func (r *PhysicalDeviceRegistry) UpdateIOSDevices(devices []PhysicalIOSDevice, avail bool, lastErr string) {
	cp := make([]PhysicalIOSDevice, len(devices))
	copy(cp, devices)
	r.mu.Lock()
	r.iosDevices = cp
	r.iosAvail = avail
	r.iosLastErr = lastErr
	r.mu.Unlock()
}

func (r *PhysicalDeviceRegistry) GetIOSDevices() ([]PhysicalIOSDevice, bool, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := make([]PhysicalIOSDevice, len(r.iosDevices))
	copy(cp, r.iosDevices)
	return cp, r.iosAvail, r.iosLastErr
}

func (r *PhysicalDeviceRegistry) UpdateAndroidDevices(devices []PhysicalAndroidDevice, adbFound bool, lastErr string) {
	cp := make([]PhysicalAndroidDevice, len(devices))
	copy(cp, devices)
	r.mu.Lock()
	r.androidDevices = cp
	r.adbFound = adbFound
	r.androidLastErr = lastErr
	r.mu.Unlock()
}

// UpdateSingleAndroidDevice atomically refreshes one physical Android device entry
// after a targeted mutation without blocking on a full multi-device adb sweep.
func (r *PhysicalDeviceRegistry) UpdateSingleAndroidDevice(dev PhysicalAndroidDevice) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.androidDevices {
		if r.androidDevices[i].Serial == dev.Serial {
			r.androidDevices[i] = dev
			return
		}
	}
	r.androidDevices = append(r.androidDevices, dev)
}

func (r *PhysicalDeviceRegistry) GetAndroidDevices() ([]PhysicalAndroidDevice, bool, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := make([]PhysicalAndroidDevice, len(r.androidDevices))
	copy(cp, r.androidDevices)
	return cp, r.adbFound, r.androidLastErr
}

func (r *PhysicalDeviceRegistry) UpdateTelemetry(snap MobileTelemetrySnapshot) {
	r.mu.Lock()
	r.telemetry = cloneTelemetrySnapshot(snap)
	r.mu.Unlock()
}

func (r *PhysicalDeviceRegistry) ClearTelemetry() {
	r.mu.Lock()
	r.telemetry = MobileTelemetrySnapshot{
		ProbeTokens:      map[string]ProbeObservation{},
		SessionProbes:    map[string]ProbeObservation{},
		SessionClientIPs: map[string]string{},
	}
	r.mu.Unlock()
}

func (r *PhysicalDeviceRegistry) GetTelemetry() MobileTelemetrySnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return cloneTelemetrySnapshot(r.telemetry)
}

func cloneTelemetrySnapshot(snap MobileTelemetrySnapshot) MobileTelemetrySnapshot {
	out := MobileTelemetrySnapshot{
		UpdatedAt:        snap.UpdatedAt,
		Available:        snap.Available,
		Clients:          make([]LANClientStatus, len(snap.Clients)),
		ProbeTokens:      make(map[string]ProbeObservation, len(snap.ProbeTokens)),
		SessionProbes:    make(map[string]ProbeObservation, len(snap.SessionProbes)),
		SessionClientIPs: make(map[string]string, len(snap.SessionClientIPs)),
	}
	copy(out.Clients, snap.Clients)
	for k, v := range snap.ProbeTokens {
		out.ProbeTokens[k] = v
	}
	for k, v := range snap.SessionProbes {
		out.SessionProbes[k] = v
	}
	for k, v := range snap.SessionClientIPs {
		out.SessionClientIPs[k] = v
	}
	return out
}

func (r *PhysicalDeviceRegistry) HasAnyAndroidUSBProxy() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, d := range r.androidDevices {
		if d.IsUSBProxyConfigured() {
			return true
		}
	}
	return false
}

func (r *PhysicalDeviceRegistry) IsKnownOnlineAndroid(serial string) bool {
	if !isValidAdbSerial(serial) {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, d := range r.androidDevices {
		if d.Serial == serial && d.Online() {
			return true
		}
	}
	return false
}

func (r *PhysicalDeviceRegistry) HasRecentCATrustForIP(ip, sid, platform string, now time.Time) bool {
	if ip == "" || isHostOwnIP(ip) {
		return false
	}
	r.mu.RLock()
	rec, ok := r.trustedIPs[ip]
	r.mu.RUnlock()
	return ok && caTrustRecordMatches(rec, sid, platform, now)
}

func caTrustRecordMatches(rec caTrustRecord, sid, platform string, now time.Time) bool {
	if rec.Timestamp.IsZero() || now.Sub(rec.Timestamp) > caTrustEvidenceTTL {
		return false
	}
	if rec.SID != "" && sid != "" && rec.SID != sid {
		return false
	}
	if rec.Platform != "" && platform != "" && rec.Platform != platform {
		return false
	}
	return true
}

// TouchSetupSession creates or updates a phone's browser setup session, preserving
// its real phone IP when requests hairpin through local mitmproxy.
func (r *PhysicalDeviceRegistry) TouchSetupSession(sid, callerIP, platform string, now time.Time) (*SetupSession, error) {
	return r.TouchSetupSessionWithAttempt(sid, callerIP, platform, "", now)
}

// TouchSetupSessionWithAttempt creates or updates a phone's browser setup session
// and optionally associates a per-attempt QR correlation token (attemptID).
func (r *PhysicalDeviceRegistry) TouchSetupSessionWithAttempt(sid, callerIP, platform, attemptID string, now time.Time) (*SetupSession, error) {
	plat := normalizeDevicePlatform(platform)
	hairpinned := isHostOwnIP(callerIP)
	validAttempt := ""
	if isValidAttemptID(attemptID) {
		validAttempt = attemptID
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var sess *SetupSession
	if isValidSessionID(sid) {
		if existing, ok := r.sessions[sid]; ok && (existing.ClientIP == "" || existing.ClientIP == callerIP || hairpinned) {
			sess = existing
		}
	}
	if sess == nil {
		freshSID, err := newCryptoHexToken(8)
		if err != nil {
			return nil, err
		}
		sess = &SetupSession{SID: freshSID}
		r.sessions[freshSID] = sess
	}
	if callerIP != "" && !hairpinned {
		sess.ClientIP = callerIP
		// If DHCP reassigned this IP to a different session or platform, invalidate stale IP-only CA trust.
		if prev, ok := r.trustedIPs[callerIP]; ok {
			if (prev.SID != "" && prev.SID != sess.SID) || (prev.Platform != "" && plat != "" && prev.Platform != plat) {
				delete(r.trustedIPs, callerIP)
			}
		}
	}
	if plat != "" {
		sess.Platform = plat
		r.latestSIDByPlatform[plat] = sess.SID
	}
	if validAttempt != "" {
		sess.AttemptID = validAttempt
	}
	sess.LANSeenAt = now

	if len(r.sessions) > maxVerifySessions {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range r.sessions {
			if k == r.latestSIDByPlatform["ios"] || k == r.latestSIDByPlatform["android"] {
				continue
			}
			if oldestKey == "" || v.LANSeenAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.LANSeenAt
			}
		}
		if oldestKey != "" {
			delete(r.sessions, oldestKey)
			clearDiagOnce("mobile-setup-open-" + oldestKey)
			clearDiagOnce("mobile-ping-" + oldestKey)
			clearDiagOnce("mobile-verify-" + oldestKey)
		}
	}

	cp := *sess
	return &cp, nil
}

// GetSetupSession returns a copy of the session if sid exists and is accessible to caller.
func (r *PhysicalDeviceRegistry) GetSetupSession(sid, callerIP string, isDesktop bool) (*SetupSession, bool) {
	if !isValidSessionID(sid) {
		return nil, false
	}
	hairpinned := isHostOwnIP(callerIP)
	r.mu.RLock()
	defer r.mu.RUnlock()
	found, ok := r.sessions[sid]
	if !ok {
		return nil, false
	}
	if !isDesktop && found.ClientIP != "" && found.ClientIP != callerIP && !hairpinned {
		return nil, false
	}
	cp := *found
	return &cp, true
}

// RecordCATrustProbe records a successful direct HTTPS TLS probe against the ephemeral
// CA-signed listener (:8896), scoped to both session ID and IP when available.
func (r *PhysicalDeviceRegistry) RecordCATrustProbe(sid, nonce, callerIP string, now time.Time) {
	hairpinned := isHostOwnIP(callerIP)
	r.mu.Lock()
	defer r.mu.Unlock()

	var matchedSID, matchedPlat string
	if isValidSessionID(sid) {
		if sess, ok := r.sessions[sid]; ok && (sess.ClientIP == "" || sess.ClientIP == callerIP || hairpinned) {
			sess.CATrustedAt = now
			if isValidSessionID(nonce) {
				sess.CATrustedNonce = nonce
			}
			matchedSID = sess.SID
			matchedPlat = sess.Platform
		}
	}

	if callerIP != "" && !hairpinned {
		r.trustedIPs[callerIP] = caTrustRecord{
			Timestamp: now,
			SID:       matchedSID,
			Platform:  matchedPlat,
		}
		if len(r.trustedIPs) > maxTrustedIPs {
			cutoff := now.Add(-caTrustEvidenceTTL)
			for k, rec := range r.trustedIPs {
				if rec.Timestamp.Before(cutoff) {
					delete(r.trustedIPs, k)
				}
			}
		}
	}
}

// RecordSessionCheckResult persists resolved phone IP and fresh-nonce verification
// results onto the owning session so desktop polling stays immediately in sync.
func (r *PhysicalDeviceRegistry) RecordSessionCheckResult(sid, nonce string, ver DeviceVerification, now time.Time) {
	if !isValidSessionID(sid) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	live, ok := r.sessions[sid]
	if !ok {
		return
	}
	if ver.ClientIP != "" && !isHostOwnIP(ver.ClientIP) {
		live.ClientIP = ver.ClientIP
	}
	if nonce != "" {
		if ver.ProxyOK {
			live.ProxyVerifiedAt = now
			live.LastProxyCheckFailedAt = time.Time{}
			if ver.ProxyHTTPSOK {
				live.ProxyHTTPSVerifiedAt = now
				live.CATrustedAt = now
				live.CATrustedNonce = nonce
			} else {
				// Clear stale HTTPS verification when a fresh check shows HTTP-only or untrusted TLS.
				live.ProxyHTTPSVerifiedAt = time.Time{}
			}
		} else {
			live.ProxyVerifiedAt = time.Time{}
			live.ProxyHTTPSVerifiedAt = time.Time{}
			live.LastProxyCheckFailedAt = now
		}
	}
}

// Snapshot builds a reconciled, platform-isolated, point-in-time view of every
// connected or active physical device.
func (r *PhysicalDeviceRegistry) Snapshot(now time.Time) RegistrySnapshot {
	r.mu.RLock()
	iosDevs := make([]PhysicalIOSDevice, len(r.iosDevices))
	copy(iosDevs, r.iosDevices)
	iosAvail := r.iosAvail
	iosLastErr := r.iosLastErr

	androidDevs := make([]PhysicalAndroidDevice, len(r.androidDevices))
	copy(androidDevs, r.androidDevices)
	adbFound := r.adbFound
	androidLastErr := r.androidLastErr

	telemetry := cloneTelemetrySnapshot(r.telemetry)

	sessions := make([]SetupSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		if now.Sub(s.LANSeenAt) <= 30*time.Minute {
			sessions = append(sessions, *s)
		}
	}
	latestByPlat := map[string]string{
		"ios":     r.latestSIDByPlatform["ios"],
		"android": r.latestSIDByPlatform["android"],
	}
	trustedIPs := make(map[string]caTrustRecord, len(r.trustedIPs))
	for k, v := range r.trustedIPs {
		if now.Sub(v.Timestamp) <= caTrustEvidenceTTL {
			trustedIPs[k] = v
		}
	}
	r.mu.RUnlock()

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].LANSeenAt.After(sessions[j].LANSeenAt)
	})

	activeClients := make([]LANClientStatus, 0, len(telemetry.Clients))
	if telemetry.Available {
		for _, cl := range telemetry.Clients {
			if cl.IsRecent(now) {
				activeClients = append(activeClients, cl)
			}
		}
	}

	usbProxyCount := 0
	for _, ad := range androidDevs {
		if ad.IsUSBProxyConfigured() {
			usbProxyCount++
		}
	}

	// Count distinct real Wi-Fi IPs claiming iOS across sessions and live clients.
	// Only correlate Wi-Fi iOS traffic/sessions onto a single USB iPhone when at most one
	// distinct iOS Wi-Fi IP is active — the instant 2+ iOS IPs exist on Wi-Fi, keep them
	// as distinct Wi-Fi cards instead of risking misattribution onto the plugged-in iPhone.
	distinctIOSIPs := map[string]bool{}
	for i := range sessions {
		if normalizeDevicePlatform(sessions[i].Platform) == "ios" {
			if ip := resolveSessionRealIP(&sessions[i], "", telemetry); ip != "" {
				distinctIOSIPs[ip] = true
			}
		}
	}
	for _, cl := range activeClients {
		if !cl.USBReverse && normalizeDevicePlatform(cl.PlatformHint) == "ios" && !isHostOwnIP(cl.IP) {
			distinctIOSIPs[cl.IP] = true
		}
	}
	allowSingleUSBIOSLink := len(iosDevs) == 1 && len(distinctIOSIPs) <= 1

	devices := make([]*ManagedDevice, 0, len(iosDevs)+len(androidDevs)+len(activeClients)+len(sessions))
	byID := map[string]*ManagedDevice{}
	sessionByDeviceID := map[string]*SetupSession{}

	addDevice := func(dev *ManagedDevice) {
		devices = append(devices, dev)
		byID[dev.ID] = dev
	}

	// 1. Seed with authoritative USB/CoreDevice hardware records.
	for i := range iosDevs {
		d := iosDevs[i]
		addDevice(&ManagedDevice{
			ID:          "ios:" + d.Identifier,
			Platform:    "ios",
			Name:        d.Name,
			DisplayName: d.DisplayName(),
			IOS:         &d,
		})
	}
	for i := range androidDevs {
		d := androidDevs[i]
		name := d.Model
		if name == "" {
			name = d.Serial
		}
		addDevice(&ManagedDevice{
			ID:          "android:" + d.Serial,
			Platform:    "android",
			Name:        name,
			DisplayName: d.DisplayName(),
			IP:          d.WiFiIP,
			SharedUSB:   d.IsUSBProxyConfigured() && usbProxyCount > 1,
			Android:     &d,
		})
	}

	// Strict IP + platform lookup: never cross-match ios <-> android, and only allow an
	// "unknown" device to be matched by exact IP when it has no conflicting platform ownership.
	findByIPAndPlatform := func(ip, plat string) *ManagedDevice {
		if ip == "" || isHostOwnIP(ip) {
			return nil
		}
		for _, dev := range devices {
			if dev.IP != ip {
				continue
			}
			if plat == "" {
				return dev
			}
			if dev.Platform == plat {
				return dev
			}
			if dev.Platform == "unknown" && dev.IOS == nil && dev.Android == nil && dev.SessionSID == "" {
				return dev
			}
		}
		return nil
	}

	// 2. Reconcile active setup sessions strictly within their own platform.
	for i := range sessions {
		sess := sessions[i]
		plat := normalizeDevicePlatform(sess.Platform)
		realIP := resolveSessionRealIP(&sess, "", telemetry)

		var target *ManagedDevice
		if realIP != "" {
			target = findByIPAndPlatform(realIP, plat)
		}
		if target == nil && plat == "ios" && allowSingleUSBIOSLink {
			cand := byID["ios:"+iosDevs[0].Identifier]
			if cand != nil && (cand.IP == "" || realIP == "" || cand.IP == realIP) {
				target = cand
			}
		}
		// Single USB-reverse Android correlation when session has no Wi-Fi IP yet.
		if target == nil && plat == "android" && usbProxyCount == 1 && realIP == "" {
			for _, dev := range devices {
				if dev.Android != nil && dev.Android.IsUSBProxyConfigured() {
					target = dev
					break
				}
			}
		}
		if target == nil {
			devID := "session:" + sess.SID
			dispName := "Wi-Fi Device"
			if plat == "ios" {
				dispName = "iPhone (Wi-Fi)"
			} else if plat == "android" {
				dispName = "Android (Wi-Fi)"
			}
			if realIP != "" {
				devID = "lan:" + realIP
				dispName = fmt.Sprintf("%s (%s)", dispName, realIP)
			}
			if existing, ok := byID[devID]; ok && (plat == "" || existing.Platform == plat || existing.Platform == "unknown") {
				target = existing
			} else {
				if existing != nil {
					devID = "session:" + sess.SID
				}
				pLabel := plat
				if pLabel == "" {
					pLabel = "unknown"
				}
				target = &ManagedDevice{
					ID:          devID,
					Platform:    pLabel,
					Name:        dispName,
					DisplayName: dispName,
					IP:          realIP,
				}
				addDevice(target)
			}
		}

		if realIP != "" && target.IP == "" {
			target.IP = realIP
		}
		if plat != "" && (target.Platform == "" || target.Platform == "unknown") {
			target.Platform = plat
		}
		if sess.LANSeenAt.After(target.LastActivity) {
			target.LastActivity = sess.LANSeenAt
		}
		// Keep the most recent session for this device (prefer latestByPlat on ties).
		prevSess := sessionByDeviceID[target.ID]
		if prevSess == nil || sess.LANSeenAt.After(prevSess.LANSeenAt) || sess.SID == latestByPlat[plat] {
			sCopy := sess
			sessionByDeviceID[target.ID] = &sCopy
			target.SessionSID = sess.SID
		}
	}

	// 3. Reconcile live mitmweb clients strictly by IP & platform.
	for i := range activeClients {
		cl := activeClients[i]
		plat := normalizeDevicePlatform(cl.PlatformHint)

		var target *ManagedDevice
		if !cl.USBReverse {
			target = findByIPAndPlatform(cl.IP, plat)
		}
		if target == nil && plat == "ios" && !cl.USBReverse && allowSingleUSBIOSLink {
			cand := byID["ios:"+iosDevs[0].Identifier]
			if cand != nil && (cand.IP == "" || cand.IP == cl.IP) {
				target = cand
			}
		}
		if target == nil && cl.USBReverse && usbProxyCount == 1 {
			for _, dev := range devices {
				if dev.Android != nil && dev.Android.IsUSBProxyConfigured() {
					target = dev
					break
				}
			}
		}
		if target == nil {
			if cl.USBReverse {
				// 2+ USB Android devices share 127.0.0.1; keep aggregate in ActiveClients without
				// falsely attributing it to a single device card.
				continue
			}
			devID := "lan:" + cl.IP
			if existing, ok := byID[devID]; ok {
				target = existing
			} else {
				pLabel := plat
				if pLabel == "" {
					pLabel = "unknown"
				}
				label := cl.IP
				if pLabel == "ios" {
					label = "iPhone (" + cl.IP + ")"
				} else if pLabel == "android" {
					label = "Android (" + cl.IP + ")"
				}
				target = &ManagedDevice{
					ID:          devID,
					Platform:    pLabel,
					Name:        label,
					DisplayName: label,
					IP:          cl.IP,
				}
				addDevice(target)
			}
		}

		if !cl.USBReverse && target.IP == "" {
			target.IP = cl.IP
		}
		if plat != "" && (target.Platform == "" || target.Platform == "unknown") {
			target.Platform = plat
		}
		clCopy := cl
		if target.Traffic == nil || cl.LastSeen.After(target.Traffic.LastSeen) {
			target.Traffic = &clCopy
		}
		if cl.LastSeen.After(target.LastActivity) {
			target.LastActivity = cl.LastSeen
		}
	}

	// 4. Compute authoritative per-device verification state once for every ManagedDevice.
	finalDevices := make([]ManagedDevice, 0, len(devices))
	for _, dev := range devices {
		sess := sessionByDeviceID[dev.ID]
		dev.Verification = evaluateDeviceVerificationCore(dev, sess, dev.Traffic, "", true, telemetry, trustedIPs, now)
		finalDevices = append(finalDevices, *dev)
	}

	return RegistrySnapshot{
		Now:            now,
		Devices:        finalDevices,
		IOSDevices:     iosDevs,
		IOSAvailable:   iosAvail,
		IOSLastErr:     iosLastErr,
		AndroidDevices: androidDevs,
		ADBFound:       adbFound,
		AndroidLastErr: androidLastErr,
		Telemetry:      telemetry,
		ActiveClients:  activeClients,
		USBProxyCount:  usbProxyCount,
	}
}

func resolveSessionRealIP(sess *SetupSession, nonce string, telemetry MobileTelemetrySnapshot) string {
	if sess == nil {
		return ""
	}
	if sess.ClientIP != "" && !isHostOwnIP(sess.ClientIP) {
		return sess.ClientIP
	}
	if nonce != "" {
		if obs, ok := telemetry.ProbeTokens[nonce]; ok && !isHostOwnIP(obs.ClientIP) {
			return obs.ClientIP
		}
	}
	if obs, ok := telemetry.SessionProbes[sess.SID]; ok && !isHostOwnIP(obs.ClientIP) {
		return obs.ClientIP
	}
	if ip := telemetry.SessionClientIPs[sess.SID]; ip != "" && !isHostOwnIP(ip) {
		return ip
	}
	return ""
}

// evaluateDeviceVerificationCore is the single canonical verification state machine
// shared by desktop reconciliation (nonce == "") and strict per-session phone checks (nonce != "").
func evaluateDeviceVerificationCore(
	dev *ManagedDevice,
	sess *SetupSession,
	traffic *LANClientStatus,
	nonce string,
	allowDetail bool,
	telemetry MobileTelemetrySnapshot,
	trustedIPs map[string]caTrustRecord,
	now time.Time,
) DeviceVerification {
	var ver DeviceVerification
	if dev != nil {
		ver.DeviceID = dev.ID
		ver.DeviceName = dev.Name
		ver.Platform = dev.Platform
		ver.ClientIP = dev.IP
	}
	if sess != nil {
		ver.SID = sess.SID
		if ver.Platform == "" || ver.Platform == "unknown" {
			ver.Platform = normalizeDevicePlatform(sess.Platform)
		}
		if ver.ClientIP == "" {
			ver.ClientIP = resolveSessionRealIP(sess, nonce, telemetry)
		}
		if !sess.LANSeenAt.IsZero() && now.Sub(sess.LANSeenAt) <= 30*time.Minute {
			ver.SetupPageReached = true
			ver.AttemptID = sess.AttemptID
			age := int(now.Sub(sess.LANSeenAt).Seconds())
			if age < 0 {
				age = 0
			}
			ver.SetupSeenAgeSec = age
			ver.SetupPageLive = age <= 25
			ver.LANOK = true
		}
		// CA trust from direct HTTPS probe (:8896).
		if !sess.CATrustedAt.IsZero() && now.Sub(sess.CATrustedAt) <= caTrustEvidenceTTL {
			if nonce == "" || sess.CATrustedNonce == nonce {
				ver.CATrusted = true
			}
		}

		// Proxy routing via fresh nonce (strict) or session-scoped probe / persisted state (passive).
		if nonce != "" {
			if obs, ok := telemetry.ProbeTokens[nonce]; ok && now.Sub(obs.Observed) <= probeEvidenceTTL {
				if ver.ClientIP == "" && !isHostOwnIP(obs.ClientIP) {
					ver.ClientIP = obs.ClientIP
				}
				ver.ProxyOK = true
				if obs.HTTPS {
					ver.ProxyHTTPSOK = true
					ver.CATrusted = true
				}
			}
		} else {
			if obs, ok := telemetry.SessionProbes[sess.SID]; ok && now.Sub(obs.Observed) <= probeEvidenceTTL &&
				(sess.LastProxyCheckFailedAt.IsZero() || obs.Observed.After(sess.LastProxyCheckFailedAt)) {
				if ver.ClientIP == "" && !isHostOwnIP(obs.ClientIP) {
					ver.ClientIP = obs.ClientIP
				}
				ver.ProxyOK = true
				if obs.HTTPS {
					ver.ProxyHTTPSOK = true
					ver.CATrusted = true
				}
			} else if !sess.ProxyVerifiedAt.IsZero() && now.Sub(sess.ProxyVerifiedAt) <= probeEvidenceTTL {
				ver.ProxyOK = true
				if !sess.ProxyHTTPSVerifiedAt.IsZero() && now.Sub(sess.ProxyHTTPSVerifiedAt) <= probeEvidenceTTL {
					ver.ProxyHTTPSOK = true
					ver.CATrusted = true
				}
			}
		}
	}

	// Session/platform-scoped IP fallback for passive checks.
	if nonce == "" && !ver.CATrusted && ver.ClientIP != "" {
		if rec, ok := trustedIPs[ver.ClientIP]; ok && caTrustRecordMatches(rec, ver.SID, ver.Platform, now) {
			ver.CATrusted = true
		}
	}

	if dev != nil && dev.Android != nil && dev.Android.IsUSBProxyConfigured() {
		ver.LANOK = true
	}

	if traffic != nil {
		if nonce == "" {
			// If the user explicitly ran a fresh check proving the proxy was turned OFF after the
			// last observed flow, don't let aged historical flows keep ProxyOK green on desktop.
			proxyInvalidatedByCheck := sess != nil && !sess.LastProxyCheckFailedAt.IsZero() && !traffic.LastSeen.After(sess.LastProxyCheckFailedAt)
			if !proxyInvalidatedByCheck {
				ver.LANOK = true
				ver.ProxyOK = true
				if traffic.State == "https_ok" {
					ver.ProxyHTTPSOK = true
					ver.CATrusted = true
				} else if traffic.State == "https_untrusted" && !ver.CATrusted {
					ver.TLSError = true
					if allowDetail {
						ver.TLSErrorDetail = traffic.LastTLSErrorMsg
					}
				}
			}
		} else {
			// Nonce-strict path: require fresh probe confirmation for ProxyOK, then correlate TLS state.
			if ver.ProxyOK && (ver.CATrusted || traffic.State == "https_ok") {
				ver.ProxyHTTPSOK = true
				ver.CATrusted = true
			} else if ver.ProxyOK && traffic.State == "https_untrusted" && !ver.CATrusted {
				ver.TLSError = true
				if allowDetail {
					ver.TLSErrorDetail = traffic.LastTLSErrorMsg
				}
			}
		}
	}

	return ver
}

// VerificationForDesktop returns the verification state strictly scoped to the
// requested desktop tab platform ("ios" or "android") and optional deviceID.
// A device from another platform is NEVER returned.
func (s RegistrySnapshot) VerificationForDesktop(platform, selectedDeviceID string) DeviceVerification {
	return s.VerificationForDesktopAttempt(platform, selectedDeviceID, "")
}

// VerificationForDesktopAttempt scopes verification to platform/deviceID and marks
// AttemptMatched when the active desktop QR attempt token reached /setup.
func (s RegistrySnapshot) VerificationForDesktopAttempt(platform, selectedDeviceID, attemptID string) DeviceVerification {
	plat := normalizeDevicePlatform(platform)
	validAttempt := ""
	if isValidAttemptID(attemptID) {
		validAttempt = attemptID
	}
	annotate := func(v DeviceVerification) DeviceVerification {
		if validAttempt != "" && v.SetupPageReached && v.AttemptID == validAttempt {
			v.AttemptMatched = true
		}
		return v
	}

	if selectedDeviceID != "" {
		for _, dev := range s.Devices {
			if dev.ID == selectedDeviceID && (plat == "" || dev.Platform == plat) {
				return annotate(dev.Verification)
			}
		}
	}

	// If a specific QR attempt token matched a device on this platform, prefer it directly.
	if validAttempt != "" {
		for _, dev := range s.Devices {
			if plat != "" && dev.Platform != plat {
				continue
			}
			if dev.Verification.SetupPageReached && dev.Verification.AttemptID == validAttempt {
				return annotate(dev.Verification)
			}
		}
	}

	var candidates []ManagedDevice
	for _, dev := range s.Devices {
		if plat != "" && dev.Platform != plat {
			continue
		}
		if dev.Verification.LANOK || dev.Verification.CATrusted || dev.Verification.ProxyOK || dev.Traffic != nil || dev.SessionSID != "" {
			candidates = append(candidates, dev)
		}
	}

	if len(candidates) == 0 {
		var hwOnly []ManagedDevice
		for _, dev := range s.Devices {
			if plat == "" || dev.Platform == plat {
				hwOnly = append(hwOnly, dev)
			}
		}
		if len(hwOnly) == 1 {
			return annotate(hwOnly[0].Verification)
		}
		return DeviceVerification{Platform: plat}
	}

	if len(candidates) == 1 {
		return annotate(candidates[0].Verification)
	}

	// Multiple active devices of the same platform: prefer one with an explicit QR setup session;
	// if multiple have no session, signal AmbiguousMultiDevice so the user can pick a card.
	var withSession []ManagedDevice
	for _, dev := range candidates {
		if dev.SessionSID != "" {
			withSession = append(withSession, dev)
		}
	}
	if len(withSession) > 0 {
		sort.Slice(withSession, func(i, j int) bool {
			return withSession[i].LastActivity.After(withSession[j].LastActivity)
		})
		return annotate(withSession[0].Verification)
	}

	return DeviceVerification{
		Platform:             plat,
		AmbiguousMultiDevice: true,
	}
}

// EvaluateMobileSession computes strict per-session verification for a mobile phone
// hitting /api/status?sid=<sid>&nonce=<nonce> using the single shared verification core.
func (r *PhysicalDeviceRegistry) EvaluateMobileSession(
	snap RegistrySnapshot,
	sess *SetupSession,
	nonce string,
	allowDetail bool,
) DeviceVerification {
	if sess == nil {
		return DeviceVerification{}
	}
	plat := normalizeDevicePlatform(sess.Platform)
	realIP := resolveSessionRealIP(sess, nonce, snap.Telemetry)

	var matchedDev *ManagedDevice
	for i := range snap.Devices {
		dev := &snap.Devices[i]
		if plat != "" && dev.Platform != plat {
			continue
		}
		if dev.SessionSID == sess.SID || (realIP != "" && dev.IP == realIP) {
			matchedDev = dev
			break
		}
	}

	var traffic *LANClientStatus
	if matchedDev != nil && matchedDev.Traffic != nil {
		traffic = matchedDev.Traffic
	} else {
		lookupIP := realIP
		if lookupIP == "" && matchedDev != nil {
			lookupIP = matchedDev.IP
		}
		for i := range snap.ActiveClients {
			cand := &snap.ActiveClients[i]
			if lookupIP != "" && cand.IP == lookupIP {
				traffic = cand
				break
			}
			if plat == "android" && cand.USBReverse && snap.USBProxyCount > 0 {
				traffic = cand
				break
			}
		}
	}

	r.mu.RLock()
	trustedCopy := make(map[string]caTrustRecord, len(r.trustedIPs))
	for k, v := range r.trustedIPs {
		trustedCopy[k] = v
	}
	r.mu.RUnlock()

	return evaluateDeviceVerificationCore(matchedDev, sess, traffic, nonce, allowDetail, snap.Telemetry, trustedCopy, snap.Now)
}

// FindDeviceByIOSID returns the reconciled ManagedDevice for an iOS identifier.
func (s RegistrySnapshot) FindDeviceByIOSID(identifier string) *ManagedDevice {
	target := "ios:" + identifier
	for i := range s.Devices {
		if s.Devices[i].ID == target {
			return &s.Devices[i]
		}
	}
	return nil
}

// FindDeviceByAndroidSerial returns the reconciled ManagedDevice for an Android serial.
func (s RegistrySnapshot) FindDeviceByAndroidSerial(serial string) *ManagedDevice {
	target := "android:" + serial
	for i := range s.Devices {
		if s.Devices[i].ID == target {
			return &s.Devices[i]
		}
	}
	return nil
}
