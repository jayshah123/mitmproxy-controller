package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	desktopCookieName      = "mc_desktop"
	maxVerifySessions      = 64
	maxTrustedIPs          = 128
	caTrustEvidenceTTL     = 10 * time.Minute
	probeEvidenceTTL       = 2 * time.Minute
	probeCertCacheInterval = 15 * time.Second
)

var validHexTokenRe = regexp.MustCompile(`^[0-9a-f]{12,32}$`)

type mobileSetupServer struct {
	opMu sync.Mutex // Serializes EnsureStarted / Stop lifecycle

	mu              sync.RWMutex
	running         bool
	desktopToken    string
	csrfToken       string
	httpSrv         *http.Server
	httpPort        int
	tlsSrv          *http.Server
	tlsPort         int
	tlsCertLANIP    string
	tlsCertMod      time.Time
	tlsCertChecked  time.Time
	tlsCert         *tls.Certificate
	registry        *PhysicalDeviceRegistry
	onHostStateHook func()
}

var appMobileSetupServer = &mobileSetupServer{
	registry: appDeviceRegistry,
}

func (s *mobileSetupServer) reg() *PhysicalDeviceRegistry {
	if s.registry != nil {
		return s.registry
	}
	return appDeviceRegistry
}

func newCryptoHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// EnsureStarted starts the embedded HTTP onboarding server (:8897) and HTTPS CA-trust
// probe server (:8896) on demand. Serialized and idempotent.
func (s *mobileSetupServer) EnsureStarted() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.RLock()
	if s.running {
		s.mu.RUnlock()
		return nil
	}
	s.mu.RUnlock()

	desktopTok, err := newCryptoHexToken(32)
	if err != nil {
		return err
	}
	csrfTok, err := newCryptoHexToken(32)
	if err != nil {
		return err
	}

	httpLn, err := listenPreferredPort(setupHTTPPort)
	if err != nil {
		return fmt.Errorf("start mobile setup HTTP listener: %w", err)
	}
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleDesktopPage)
	mux.HandleFunc("/setup", s.handleMobilePage)
	mux.HandleFunc("/ca/mitmproxy-ca-cert.pem", s.handleDownloadCAPEM)
	mux.HandleFunc("/ca/mitmproxy-ca-cert.crt", s.handleDownloadCACRT)
	mux.HandleFunc("/api/ping", s.handleMobilePing)
	mux.HandleFunc("/api/status", s.handleStatusJSON)
	mux.HandleFunc("/api/host/start-mitm", s.handleHostStartMitm)
	mux.HandleFunc("/api/host/enable-lan", s.handleHostEnableLAN)
	mux.HandleFunc("/api/android/enable-usb-proxy", s.handleAndroidEnableUSBProxy)
	mux.HandleFunc("/api/android/disable-proxy", s.handleAndroidDisableProxy)
	mux.HandleFunc("/api/android/push-cert", s.handleAndroidPushCert)

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var tlsSrv *http.Server
	var tlsPort int
	if tlsLn, tlsErr := listenPreferredPort(setupTLSProbePort); tlsErr == nil {
		tlsPort = tlsLn.Addr().(*net.TCPAddr).Port
		tlsMux := http.NewServeMux()
		tlsMux.HandleFunc("/api/tls-check", s.handleTLSProbeCheck)
		tlsSrv = &http.Server{
			Handler:           tlsMux,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: s.getProbeCertificate,
			},
		}
		go func(srv *http.Server) {
			if serveErr := srv.ServeTLS(tlsLn, "", ""); serveErr != nil && serveErr != http.ErrServerClosed {
				logDiagWarn("mobile", "HTTPS CA-trust probe server stopped: %v", serveErr)
			}
		}(tlsSrv)
	} else {
		logDiagWarn("mobile", "Unable to start HTTPS CA-trust probe listener on :%s: %v", setupTLSProbePort, tlsErr)
	}

	s.mu.Lock()
	if s.desktopToken == "" {
		s.desktopToken = desktopTok
	}
	if s.csrfToken == "" {
		s.csrfToken = csrfTok
	}
	s.running = true
	s.httpSrv = httpSrv
	s.httpPort = httpPort
	s.tlsSrv = tlsSrv
	s.tlsPort = tlsPort
	s.mu.Unlock()

	go func(srv *http.Server) {
		if serveErr := srv.Serve(httpLn); serveErr != nil && serveErr != http.ErrServerClosed {
			logDiagWarn("mobile", "Mobile setup HTTP server stopped: %v", serveErr)
			s.mu.Lock()
			if s.httpSrv == srv {
				s.running = false
				s.httpSrv = nil
			}
			s.mu.Unlock()
		}
	}(httpSrv)

	logDiagInfo("mobile", "mobile setup server listening on HTTP :%d (HTTPS CA probe :%d)", httpPort, tlsPort)
	return nil
}

func listenPreferredPort(preferred string) (net.Listener, error) {
	if ln, err := net.Listen("tcp", ":"+preferred); err == nil {
		return ln, nil
	}
	return net.Listen("tcp", ":0")
}

func (s *mobileSetupServer) Stop() {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.Lock()
	httpSrv := s.httpSrv
	tlsSrv := s.tlsSrv
	s.httpSrv = nil
	s.tlsSrv = nil
	s.running = false
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if httpSrv != nil {
		_ = httpSrv.Shutdown(ctx)
	}
	if tlsSrv != nil {
		_ = tlsSrv.Shutdown(ctx)
	}
}

func (s *mobileSetupServer) BoundPorts() (httpPort, tlsPort int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.httpPort, s.tlsPort
}

func (s *mobileSetupServer) DesktopURL(platform, deviceID string) string {
	s.mu.RLock()
	port := s.httpPort
	tok := s.desktopToken
	s.mu.RUnlock()
	portStr := setupHTTPPort
	if port > 0 {
		portStr = strconv.Itoa(port)
	}
	vals := url.Values{}
	if platform == "android" || platform == "ios" {
		vals.Set("platform", platform)
	}
	if deviceID != "" {
		vals.Set("device", deviceID)
	}
	vals.Set("token", tok)
	return fmt.Sprintf("http://%s/?%s", net.JoinHostPort(proxyHost, portStr), vals.Encode())
}

func (s *mobileSetupServer) MobileURL(lanIP, platform string) string {
	s.mu.RLock()
	port := s.httpPort
	s.mu.RUnlock()
	portStr := setupHTTPPort
	if port > 0 {
		portStr = strconv.Itoa(port)
	}
	host := lanIP
	if host == "" {
		host = proxyHost
	}
	base := fmt.Sprintf("http://%s/setup", net.JoinHostPort(host, portStr))
	if platform == "android" || platform == "ios" {
		return base + "?p=" + platform
	}
	return base
}

func (s *mobileSetupServer) getProbeCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	var connIP string
	if hello != nil && hello.Conn != nil && hello.Conn.LocalAddr() != nil {
		if h, _, err := net.SplitHostPort(hello.Conn.LocalAddr().String()); err == nil {
			connIP = strings.TrimPrefix(strings.Trim(h, "[]"), "::ffff:")
		}
	}

	s.mu.RLock()
	cached := s.tlsCert
	checkedAt := s.tlsCertChecked
	cachedIP := s.tlsCertLANIP
	cachedMod := s.tlsCertMod
	s.mu.RUnlock()

	if cached != nil && cached.Leaf != nil && now.Sub(checkedAt) < probeCertCacheInterval && now.Add(time.Hour).Before(cached.Leaf.NotAfter) {
		if connIP == "" || certCoversIP(cached.Leaf, connIP) {
			return cached, nil
		}
	}

	caPath := getMitmproxyCAPEMPath()
	info, err := os.Stat(caPath)
	if err != nil {
		return nil, fmt.Errorf("mitmproxy CA bundle not found at %s (start mitmproxy first)", caPath)
	}
	lanIP := detectPrimaryLANIP()

	if cached != nil && cached.Leaf != nil && cachedIP == lanIP && cachedMod.Equal(info.ModTime()) &&
		now.Add(time.Hour).Before(cached.Leaf.NotAfter) && (connIP == "" || certCoversIP(cached.Leaf, connIP)) {
		s.mu.Lock()
		s.tlsCertChecked = now
		s.mu.Unlock()
		return cached, nil
	}

	caCert, caKey, err := loadMitmproxyCAKeyPair(caPath)
	if err != nil {
		logDiagOnce("mobile-tls-probe-cert-err", "WARN", "mobile", "unable to load mitmproxy CA keypair for HTTPS probe: %v", err)
		return nil, err
	}
	leaf, err := buildEphemeralProbeTLSCert(caCert, caKey, lanIP, connIP)
	if err != nil {
		logDiagOnce("mobile-tls-probe-cert-err", "WARN", "mobile", "unable to build ephemeral HTTPS probe cert: %v", err)
		return nil, err
	}
	clearDiagOnce("mobile-tls-probe-cert-err")
	logDiagOnce("mobile-tls-probe-cert-ok", "INFO", "mobile", "ephemeral HTTPS CA probe cert ready (lan_ip=%s, conn_ip=%s)", lanIP, connIP)

	s.mu.Lock()
	s.tlsCert = &leaf
	s.tlsCertLANIP = lanIP
	s.tlsCertMod = info.ModTime()
	s.tlsCertChecked = now
	s.mu.Unlock()
	return &leaf, nil
}

func certCoversIP(cert interface{ VerifyHostname(string) error }, ip string) bool {
	if cert == nil || ip == "" {
		return true
	}
	return cert.VerifyHostname(ip) == nil
}

func requestClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return strings.TrimPrefix(strings.Trim(host, "[]"), "::ffff:")
}

func isLoopbackRequest(r *http.Request) bool {
	return isLoopbackIPString(requestClientIP(r))
}

func (s *mobileSetupServer) isAllowedDesktopHost(r *http.Request) bool {
	s.mu.RLock()
	port := s.httpPort
	s.mu.RUnlock()
	portStr := setupHTTPPort
	if port > 0 {
		portStr = strconv.Itoa(port)
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	allowed := []string{
		"127.0.0.1:" + portStr,
		"localhost:" + portStr,
		"[::1]:" + portStr,
		"127.0.0.1",
		"localhost",
		"[::1]",
	}
	for _, a := range allowed {
		if host == a {
			return true
		}
	}
	return false
}

func constantTimeEquals(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// isAuthorizedDesktopRequest enforces loopback client, strict localhost Host header
// (blocks DNS rebinding), AND the per-launch desktop session cookie (blocks LAN clients
// that bounce through the local mitmproxy forward proxy to appear as 127.0.0.1).
func (s *mobileSetupServer) isAuthorizedDesktopRequest(r *http.Request) bool {
	if !isLoopbackRequest(r) || !s.isAllowedDesktopHost(r) {
		return false
	}
	ck, err := r.Cookie(desktopCookieName)
	if err != nil || ck == nil {
		return false
	}
	s.mu.RLock()
	expected := s.desktopToken
	s.mu.RUnlock()
	return constantTimeEquals(ck.Value, expected)
}

func (s *mobileSetupServer) authorizeLocalMutation(w http.ResponseWriter, r *http.Request) bool {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !s.isAuthorizedDesktopRequest(r) {
		logDiagOnce("mobile-auth-block-desktop", "WARN", "mobile", "blocked unauthorized desktop API mutation %s from %s (host=%s)", r.URL.Path, requestClientIP(r), r.Host)
		http.Error(w, "desktop host control requires an authorized localhost session", http.StatusForbidden)
		return false
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" {
		logDiagOnce("mobile-auth-block-sfs", "WARN", "mobile", "blocked cross-site mutation %s (Sec-Fetch-Site=%s)", r.URL.Path, sfs)
		http.Error(w, "cross-site request blocked", http.StatusForbidden)
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		expectedOrigin := "http://" + strings.ToLower(strings.TrimSpace(r.Host))
		if !strings.EqualFold(origin, expectedOrigin) {
			logDiagOnce("mobile-auth-block-origin", "WARN", "mobile", "blocked origin mismatch on %s (origin=%s host=%s)", r.URL.Path, origin, r.Host)
			http.Error(w, "origin mismatch", http.StatusForbidden)
			return false
		}
	}
	s.mu.RLock()
	expectedCSRF := s.csrfToken
	s.mu.RUnlock()
	if !constantTimeEquals(r.Header.Get("X-MC-Token"), expectedCSRF) {
		logDiagOnce("mobile-auth-block-csrf", "WARN", "mobile", "blocked mutation %s with invalid CSRF token", r.URL.Path)
		http.Error(w, "invalid security token", http.StatusForbidden)
		return false
	}
	return true
}

func addSecurityHeaders(w http.ResponseWriter, isHTML bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if isHTML {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src *; frame-ancestors 'none'")
	}
}

func isValidSessionID(sid string) bool {
	return validHexTokenRe.MatchString(sid)
}

func shortSID(sid string) string {
	if len(sid) > 8 {
		return sid[:8]
	}
	if sid == "" {
		return "none"
	}
	return sid
}

func (s *mobileSetupServer) handleDownloadCAPEM(w http.ResponseWriter, r *http.Request) {
	// Omit `attachment` for iOS Safari so it opens the native Profile Download prompt reliably.
	s.serveCACert(w, r, `inline; filename="mitmproxy-ca-cert.pem"`)
}

func (s *mobileSetupServer) handleDownloadCACRT(w http.ResponseWriter, r *http.Request) {
	s.serveCACert(w, r, `attachment; filename="mitmproxy-ca-cert.crt"`)
}

func (s *mobileSetupServer) serveCACert(w http.ResponseWriter, r *http.Request, disposition string) {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := readMitmproxyPublicCertPEM()
	if err != nil {
		logDiagWarn("mobile", "CA cert download failed (%s, caller=%s): %v", r.URL.Path, requestClientIP(r), err)
		http.Error(w, "mitmproxy CA certificate not found — start mitmproxy first to generate it", http.StatusNotFound)
		return
	}
	if r.Method == http.MethodGet {
		caller := requestClientIP(r)
		logDiagInfo("mobile", "served CA cert %s (caller=%s, hairpinned=%t)", r.URL.Path, caller, isHostOwnIP(caller))
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (s *mobileSetupServer) handleMobilePing(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	plat := strings.TrimSpace(r.URL.Query().Get("p"))
	if plat != "ios" && plat != "android" {
		plat = detectPlatformFromUserAgent(r.UserAgent())
	}
	ip := requestClientIP(r)
	sess, err := s.reg().TouchSetupSession(sid, ip, plat, time.Now())
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"sid":       sess.SID,
		"client_ip": sess.ClientIP,
		"platform":  sess.Platform,
	})
}

func (s *mobileSetupServer) handleTLSProbeCheck(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, false)
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	nonce := strings.TrimSpace(r.URL.Query().Get("nonce"))
	ip := requestClientIP(r)
	s.reg().RecordCATrustProbe(sid, nonce, ip, time.Now())
	logDiagOnce("mobile-tls-probe-last", "INFO", "mobile", "direct HTTPS CA probe succeeded (sid=%s, caller=%s, hairpinned=%t)", shortSID(sid), ip, isHostOwnIP(ip))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"ca_trusted": true,
		"client_ip":  ip,
	})
}

func (s *mobileSetupServer) handleHostStartMitm(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	msg := startMitm()
	logDiagActionMessage("mitm", msg)
	s.notifyHostChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": !isActionFailureMessage(msg), "message": msg})
}

func (s *mobileSetupServer) handleHostEnableLAN(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	msg, err := enableLANModeAndRestartIfNeeded()
	if err != nil {
		logDiagError("mobile", "enable LAN mode failed: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	logDiagInfo("mobile", "%s", msg)
	s.notifyHostChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *mobileSetupServer) handleAndroidEnableUSBProxy(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	serial := strings.TrimSpace(r.URL.Query().Get("serial"))
	if !isKnownOnlinePhysicalAndroid(serial) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "unknown or offline physical Android device"})
		return
	}
	msg, err := enablePhysicalAndroidUSBProxy(serial)
	if err != nil {
		logDiagError("android-physical", "enable USB proxy failed for %s: %v", serial, err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	logDiagInfo("android-physical", "%s", msg)
	s.notifyHostChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *mobileSetupServer) handleAndroidDisableProxy(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	serial := strings.TrimSpace(r.URL.Query().Get("serial"))
	if !isKnownOnlinePhysicalAndroid(serial) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "unknown or offline physical Android device"})
		return
	}
	msg, err := disablePhysicalAndroidProxy(serial)
	if err != nil {
		logDiagError("android-physical", "disable proxy failed for %s: %v", serial, err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	logDiagInfo("android-physical", "%s", msg)
	s.notifyHostChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *mobileSetupServer) handleAndroidPushCert(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	serial := strings.TrimSpace(r.URL.Query().Get("serial"))
	if !isKnownOnlinePhysicalAndroid(serial) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "unknown or offline physical Android device"})
		return
	}
	msg, err := pushCACertToPhysicalAndroid(serial)
	if err != nil {
		logDiagError("android-physical", "push CA cert failed for %s: %v", serial, err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	logDiagInfo("android-physical", "%s", msg)
	s.notifyHostChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *mobileSetupServer) notifyHostChanged() {
	s.mu.RLock()
	fn := s.onHostStateHook
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

type setupStatusResponse struct {
	DesktopAuthorized      bool                          `json:"desktop_authorized"`
	HostOS                 string                        `json:"host_os"`
	MitmRunning            bool                          `json:"mitm_running"`
	WebUIAvailable     bool                    `json:"web_ui_available"`
	TelemetryAvailable bool                    `json:"telemetry_available"`
	WebUIURL           string                  `json:"web_ui_url,omitempty"`
	AllowLAN           bool                    `json:"allow_lan"`
	MitmListeningLAN   bool                    `json:"mitm_listening_lan"`
	ProfilePinsHost    bool                    `json:"profile_pins_host"`
	LANIP              string                  `json:"lan_ip"`
	ProxyPort          string                  `json:"proxy_port"`
	HTTPPort           int                     `json:"http_port"`
	TLSProbePort       int                     `json:"tls_probe_port"`
	TLSProbeReady      bool                    `json:"tls_probe_ready"`
	CertReady          bool                    `json:"cert_ready"`
	CAFingerprint      string                  `json:"ca_fingerprint,omitempty"`
	MobileURLIOS           string                        `json:"mobile_url_ios"`
	MobileURLAndroid       string                        `json:"mobile_url_android"`
	QRIOS                  string                        `json:"qr_ios,omitempty"`
	QRAndroid              string                        `json:"qr_android,omitempty"`
	Verification           DeviceVerification            `json:"verification"`
	VerificationByPlatform map[string]DeviceVerification `json:"verification_by_platform,omitempty"`
	Devices                []ManagedDevice               `json:"devices,omitempty"`
	ActiveClients          []LANClientStatus             `json:"active_clients,omitempty"`
	IOSDevices             []PhysicalIOSDevice           `json:"ios_devices,omitempty"`
	AndroidDevices         []PhysicalAndroidDevice       `json:"android_devices,omitempty"`
}

func (s *mobileSetupServer) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	reg := s.reg()
	isDesktop := s.isAuthorizedDesktopRequest(r)
	callerIP := requestClientIP(r)
	reqSID := strings.TrimSpace(r.URL.Query().Get("sid"))
	reqNonce := strings.TrimSpace(r.URL.Query().Get("nonce"))
	reqPlatform := normalizeDevicePlatform(r.URL.Query().Get("platform"))
	reqDeviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))

	// Validate session existence & ownership BEFORE deciding whether to refresh telemetry,
	// so unauthenticated LAN clients with fabricated SIDs cannot trigger mitmweb /flows fetches.
	var sess *SetupSession
	if reqSID != "" {
		if found, ok := reg.GetSetupSession(reqSID, callerIP, isDesktop); ok {
			sess = found
		}
	}

	s.mu.RLock()
	httpPort := s.httpPort
	tlsPort := s.tlsPort
	s.mu.RUnlock()

	_, webCompat := selectedProfileCompatibility()
	webAvail := isWebUIAvailable() && webCompat
	if webAvail {
		if sess != nil && isValidSessionID(reqNonce) {
			// Explicit phone verification check: force a fresh single-flight telemetry read so
			// probe tokens that just landed are never missed due to telemetryMinRefreshGap.
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			_ = appMobileTelemetry.refresh(ctx, defaultMitmwebClient(), true)
			cancel()
		} else if isDesktop {
			// Desktop 2s polling never blocks inline on mitmweb I/O; nudge the async poller instead.
			triggerMobileTelemetryRefresh()
		}
	}

	now := time.Now()
	lanIP := detectPrimaryLANIP()
	if lanIP != "" {
		logDiagOnce("mobile-lan-ip", "INFO", "mobile", "primary LAN IPv4 detected: %s", lanIP)
	} else {
		logDiagOnce("mobile-lan-ip", "WARN", "mobile", "no usable LAN IPv4 address detected for mobile setup")
	}

	regSnap := reg.Snapshot(now)

	var ver DeviceVerification
	if isDesktop && sess == nil {
		ver = regSnap.VerificationForDesktop(reqPlatform, reqDeviceID)
	} else if sess != nil {
		ver = reg.EvaluateMobileSession(regSnap, sess, reqNonce, isDesktop)
		reg.RecordSessionCheckResult(sess.SID, reqNonce, ver, now)
		if reqNonce != "" {
			// Rebuild desktop-facing view only if needed; mobile caller already has ver.
			level := "INFO"
			if ver.TLSError {
				level = "WARN"
			}
			logDiagOnce(
				"mobile-verify-"+sess.SID,
				level,
				"mobile",
				"verification state (sid=%s, device=%s, platform=%s, client_ip=%s, lan=%t, ca_trusted=%t, proxy=%t, proxy_https=%t, tls_err=%t)",
				shortSID(sess.SID), ver.DeviceID, ver.Platform, ver.ClientIP, ver.LANOK, ver.CATrusted, ver.ProxyOK, ver.ProxyHTTPSOK, ver.TLSError,
			)
		}
	}

	if isDesktop && ver.DeviceID != "" {
		level := "INFO"
		if ver.TLSError {
			level = "WARN"
		}
		logDiagOnce(
			"mobile-verify-dev-"+ver.DeviceID,
			level,
			"mobile",
			"device verification (device=%s, platform=%s, client_ip=%s, lan=%t, ca_trusted=%t, proxy=%t, proxy_https=%t, tls_err=%t)",
			ver.DeviceID, ver.Platform, ver.ClientIP, ver.LANOK, ver.CATrusted, ver.ProxyOK, ver.ProxyHTTPSOK, ver.TLSError,
		)
	}

	_, caKeyErr := os.Stat(getMitmproxyCAPEMPath())
	fingerprint, certErr := getMitmproxyCAFingerprintSHA256()
	activeProf, _ := getSelectedProfile()

	resp := setupStatusResponse{
		DesktopAuthorized:  isDesktop,
		HostOS:             runtime.GOOS,
		MitmRunning:        isMitmproxyRunning(),
		WebUIAvailable:     webAvail,
		TelemetryAvailable: webAvail && regSnap.Telemetry.Available,
		AllowLAN:           isAllowLANEnabled(),
		MitmListeningLAN:   isMitmListeningOnLAN(),
		ProfilePinsHost:    profilePinsListenHost(activeProf),
		LANIP:              lanIP,
		ProxyPort:          proxyPort,
		HTTPPort:           httpPort,
		TLSProbePort:       tlsPort,
		TLSProbeReady:      tlsPort > 0 && caKeyErr == nil,
		CertReady:          certErr == nil,
		CAFingerprint:      fingerprint,
		MobileURLIOS:       s.MobileURL(lanIP, "ios"),
		MobileURLAndroid:   s.MobileURL(lanIP, "android"),
		Verification:       ver,
	}

	// Only expose desktop-privileged metadata (web UI URL with password, QR SVGs, unified device registry)
	// to authenticated localhost desktop sessions — never to LAN or LAN-proxied callers!
	if isDesktop {
		if resp.WebUIAvailable {
			resp.WebUIURL = getWebUIURL()
		}
		resp.VerificationByPlatform = map[string]DeviceVerification{
			"ios":     regSnap.VerificationForDesktop("ios", ""),
			"android": regSnap.VerificationForDesktop("android", ""),
		}
		resp.Devices = regSnap.Devices
		resp.ActiveClients = regSnap.ActiveClients
		resp.IOSDevices = regSnap.IOSDevices
		resp.AndroidDevices = regSnap.AndroidDevices
		if svg, err := renderQRSVG(resp.MobileURLIOS); err == nil {
			resp.QRIOS = svg
		}
		if svg, err := renderQRSVG(resp.MobileURLAndroid); err == nil {
			resp.QRAndroid = svg
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// enableLANModeAndRestartIfNeeded atomically enables LAN listening and restarts ONLY a
// controller-managed mitmproxy child (never killing unmanaged external mitmproxy/HAR runs).
func enableLANModeAndRestartIfNeeded() (string, error) {
	return transitionLANMode(true, true)
}

func toggleLANMode(enable bool) (string, error) {
	return transitionLANMode(enable, false)
}

func transitionLANMode(enable bool, autoStartIfStopped bool) (string, error) {
	mitmOpMu.Lock()
	defer mitmOpMu.Unlock()

	if prof, ok := getSelectedProfile(); ok && profilePinsListenHost(prof) {
		return "", fmt.Errorf("active profile %q pins listen_host/mode; edit the profile to change LAN binding", prof.Name)
	}

	prev := isAllowLANEnabled()
	if err := setAllowLANEnabled(enable); err != nil {
		return "", fmt.Errorf("failed to save LAN mode preference: %w", err)
	}

	// Only restart a process owned by this controller; never kill unmanaged external
	// mitmproxy sessions or in-progress `mitmdump --no-server` HAR conversions.
	if hasManagedMitmProcess() {
		if enable && isMitmListeningOnLAN() {
			return "LAN mode is already enabled (" + formatLANProxyAddress(detectPrimaryLANIP()) + ")", nil
		}
		if !enable && !isMitmListeningOnLAN() {
			return "LAN mode is already disabled (localhost only)", nil
		}
		stopMsg := stopMitmLocked(false)
		if isActionFailureMessage(stopMsg) {
			_ = setAllowLANEnabled(prev)
			return "", fmt.Errorf("could not stop mitmproxy to apply LAN mode: %s", stopMsg)
		}
		startMsg := startMitmLocked()
		if isActionFailureMessage(startMsg) {
			return "", fmt.Errorf("LAN preference saved, but mitmproxy failed to restart: %s", startMsg)
		}
		if enable {
			return "LAN mode enabled — " + startMsg, nil
		}
		return "LAN mode disabled — " + startMsg, nil
	}

	if checkExistingMitmproxy() {
		if enable {
			return "LAN mode saved — restart the external mitmproxy process manually to listen on 0.0.0.0:" + proxyPort, nil
		}
		return "LAN mode disabled in config — restart the external mitmproxy process manually", nil
	}

	if enable && autoStartIfStopped {
		startMsg := startMitmLocked()
		if isActionFailureMessage(startMsg) {
			return "", fmt.Errorf("LAN preference saved, but failed to start mitmproxy: %s", startMsg)
		}
		return "LAN mode enabled — " + startMsg, nil
	}

	if enable {
		return "LAN mode enabled (will bind 0.0.0.0:" + proxyPort + " on next start)", nil
	}
	return "LAN mode disabled (localhost only)", nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *mobileSetupServer) handleDesktopPage(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, true)
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Non-loopback or non-localhost Host headers (including DNS rebinding) go straight to /setup.
	if !isLoopbackRequest(r) || !s.isAllowedDesktopHost(r) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}

	platform := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("platform")))
	if platform != "android" && platform != "ios" {
		if runtime.GOOS == "windows" {
			platform = "android"
		} else {
			platform = "ios"
		}
	}

	deviceID := strings.TrimSpace(r.URL.Query().Get("device"))

	s.mu.RLock()
	expectedTok := s.desktopToken
	csrf := s.csrfToken
	s.mu.RUnlock()

	// Accept per-launch desktop token on localhost, set HttpOnly SameSite=Strict cookie,
	// and redirect so the token is stripped from the active address bar and Referer headers.
	if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
		if constantTimeEquals(qTok, expectedTok) {
			http.SetCookie(w, &http.Cookie{
				Name:     desktopCookieName,
				Value:    expectedTok,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			redir := url.Values{}
			redir.Set("platform", platform)
			if deviceID != "" {
				redir.Set("device", deviceID)
			}
			http.Redirect(w, r, "/?"+redir.Encode(), http.StatusFound)
			return
		}
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}

	// Require the authorized desktop cookie (blocks LAN clients bounced through local mitmproxy).
	if !s.isAuthorizedDesktopRequest(r) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}

	data := struct {
		InitialPlatform string
		InitialDeviceID string
		CSRFToken       string
		ProxyPort       string
	}{
		InitialPlatform: platform,
		InitialDeviceID: deviceID,
		CSRFToken:       csrf,
		ProxyPort:       proxyPort,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = desktopSetupTmpl.Execute(w, data)
}

func (s *mobileSetupServer) handleMobilePage(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, true)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	platform := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("p")))
	if platform != "ios" && platform != "android" {
		platform = detectPlatformFromUserAgent(r.UserAgent())
	}
	if platform != "android" {
		platform = "ios"
	}

	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	ip := requestClientIP(r)
	sess, err := s.reg().TouchSetupSession(sid, ip, platform, time.Now())
	if err != nil {
		http.Error(w, "failed to initialize setup session", http.StatusInternalServerError)
		return
	}
	logDiagOnce("mobile-setup-open-"+sess.SID, "INFO", "mobile", "phone opened /setup (sid=%s, platform=%s, caller=%s, hairpinned=%t)", shortSID(sess.SID), platform, ip, isHostOwnIP(ip))

	lanIP := detectPrimaryLANIP()
	s.mu.RLock()
	tlsPort := s.tlsPort
	s.mu.RUnlock()

	// Never reflect an arbitrary untrusted Host header as proxy server; use detected LAN IP.
	hostOnly := lanIP
	if hostOnly == "" {
		hostOnly = proxyHost
	}
	fingerprint, _ := getMitmproxyCAFingerprintSHA256()

	data := struct {
		Platform      string
		SID           string
		ServerHost    string
		ProxyPort     string
		TLSProbePort  string
		CAFingerprint string
	}{
		Platform:      platform,
		SID:           sess.SID,
		ServerHost:    hostOnly,
		ProxyPort:     proxyPort,
		TLSProbePort:  strconv.Itoa(tlsPort),
		CAFingerprint: fingerprint,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = mobileSetupTmpl.Execute(w, data)
}

var desktopSetupTmpl = template.Must(template.New("desktop").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mitmproxy-controller — Phone Proxy Setup</title>
<style>
  :root {
    --bg: #0b101d; --card: #141c2f; --card2: #0f172a; --border: #2c3a57;
    --text: #f8fafc; --muted: #94a3b8; --blue: #2563eb; --sky: #38bdf8;
    --green: #22c55e; --green-bg: #052e16; --amber: #f59e0b; --amber-bg: #451a03;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: radial-gradient(circle at 20% 20%, #13253a 0%, var(--bg) 60%); color: var(--text); min-height: 100vh; padding: 28px; }
  .wrap { max-width: 1020px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; margin-bottom: 18px; }
  h1 { margin: 0; font-size: 24px; }
  .sub { margin: 4px 0 0; color: var(--muted); font-size: 13.5px; }
  .tabs { display: inline-flex; background: #1e293b; border: 1px solid var(--border); border-radius: 10px; padding: 3px; gap: 4px; }
  .tab { border: none; background: transparent; color: var(--muted); padding: 7px 18px; border-radius: 7px; font-weight: 600; cursor: pointer; font-size: 13.5px; }
  .tab.active { background: var(--blue); color: #fff; }
  .pills { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; align-items: center; }
  .pill { padding: 6px 14px; border-radius: 999px; font-size: 12.5px; font-weight: 600; border: 1px solid var(--border); background: var(--card); color: var(--muted); display: inline-flex; align-items: center; gap: 6px; }
  .pill.ok { background: var(--green-bg); border-color: rgba(34,197,94,0.55); color: #86efac; }
  .pill.warn { background: var(--amber-bg); border-color: rgba(245,158,11,0.65); color: #fde68a; }
  .pill.info { background: #172554; border-color: rgba(96,165,250,0.55); color: #bfdbfe; }
  .btn { border: none; border-radius: 8px; padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 12.5px; background: var(--blue); color: #fff; text-decoration: none; display: inline-flex; align-items: center; gap: 6px; }
  .btn.green { background: #16a34a; }
  .btn.ghost { background: #1e293b; color: #e2e8f0; border: 1px solid var(--border); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .grid { display: grid; grid-template-columns: 360px 1fr; gap: 18px; }
  @media (max-width: 820px) { .grid { grid-template-columns: 1fr; } }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 18px; }
  .card h2 { margin: 0 0 6px; font-size: 15.5px; }
  .card p.hint { margin: 0 0 14px; color: var(--muted); font-size: 12.5px; line-height: 1.45; }
  .qr-box { background: #fff; border-radius: 12px; padding: 10px; width: 256px; height: 256px; margin: 10px auto 14px; display: flex; align-items: center; justify-content: center; }
  .qr-box svg { width: 100%; height: 100%; display: block; }
  .mono-box { background: var(--card2); border: 1px solid var(--border); border-radius: 9px; padding: 9px 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; color: #7dd3fc; text-align: center; word-break: break-all; }
  .fp-box { margin-top: 12px; background: var(--card2); border: 1px solid var(--border); border-radius: 9px; padding: 9px 11px; }
  .fp-box small { display: block; font-size: 10px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; margin-bottom: 4px; }
  .fp-val { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #e2e8f0; word-break: break-all; line-height: 1.4; }
  .kv-row { display: grid; grid-template-columns: 1.5fr 1fr; gap: 10px; margin-bottom: 12px; }
  .kv { background: var(--card2); border: 1px solid var(--border); border-radius: 9px; padding: 9px 12px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .kv small { display: block; font-size: 10px; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; }
  .kv strong { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14.5px; }
  .steps { margin: 0; padding-left: 18px; color: #cbd5e1; font-size: 13px; line-height: 1.65; }
  .steps li { margin-bottom: 4px; }
  .steps strong { color: #fff; }
  .note { margin-top: 10px; padding: 9px 12px; border-radius: 9px; background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.38); color: #fde68a; font-size: 12px; line-height: 1.45; }
  .vlist { display: flex; flex-direction: column; gap: 10px; margin-top: 10px; }
  .vrow { display: flex; align-items: center; gap: 12px; padding: 11px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--card2); }
  .vrow.ok { background: var(--green-bg); border-color: rgba(34,197,94,0.65); }
  .vrow.warn { background: var(--amber-bg); border-color: rgba(245,158,11,0.75); }
  .vrow.active { background: #0f1d3a; border-color: rgba(56,189,248,0.7); }
  .dot { width: 24px; height: 24px; border-radius: 999px; display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: 12px; flex-shrink: 0; background: #334155; color: #cbd5e1; }
  .vrow.ok .dot { background: var(--green); color: #052e16; }
  .vrow.warn .dot { background: var(--amber); color: #0b101d; }
  .vrow.active .dot { background: var(--sky); color: #0b101d; }
  .vtitle { font-weight: 650; font-size: 13.5px; }
  .vdet { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .vrow.ok .vdet { color: #bbf7d0; }
  .vrow.warn .vdet { color: #fef3c7; }
  .devices-bar { margin-top: 16px; display: flex; flex-direction: column; gap: 10px; }
  .dev-card { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; padding: 11px 14px; border-radius: 10px; background: var(--card2); border: 1px solid var(--border); cursor: pointer; transition: border-color 0.15s ease; }
  .dev-card:hover { border-color: rgba(56,189,248,0.65); }
  .dev-card.selected { border-color: var(--sky); background: #10203a; }
  .dev-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .reg-group { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: 11px; background: rgba(15,23,42,0.55); border: 1px solid var(--border); }
  .reg-group.active-group { border-color: rgba(56,189,248,0.55); }
  .reg-group-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 13px; font-weight: 700; color: #e2e8f0; }
  .reg-empty { color: var(--muted); font-size: 12.5px; padding: 6px 2px; }
  .stale-banner { display: none; margin-bottom: 16px; padding: 12px 14px; border-radius: 10px; background: var(--amber-bg); border: 1px solid var(--amber); color: #fef3c7; font-size: 13px; font-weight: 600; }
  .toast { position: fixed; bottom: 20px; right: 20px; background: #1e293b; border: 1px solid var(--sky); color: #fff; padding: 10px 14px; border-radius: 9px; font-size: 13px; display: none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>⚡ Phone Proxy Setup</h1>
      <p class="sub">Guided setup &amp; live HTTPS verification for physical iPhone and Android devices</p>
    </div>
    <div class="tabs" role="tablist">
      <button id="tab-ios" class="tab" data-platform="ios">iPhone (iOS)</button>
      <button id="tab-android" class="tab" data-platform="android">Android</button>
    </div>
  </div>

  <div id="session-expired-banner" class="stale-banner">⚠ mitmproxy-controller was restarted — reopen <strong>Physical Devices → Open Phone Setup Guide</strong> from the tray menu to reconnect this page.</div>

  <div id="host-pills" class="pills"></div>

  <div class="grid">
    <div class="card">
      <h2 id="qr-title">1. Scan QR with iPhone Camera</h2>
      <p class="hint" id="qr-hint">Opens setup &amp; CA download over Wi-Fi <strong>before</strong> proxy is configured (no <code>mitm.it</code> catch-22).</p>
      <div id="qr-box" class="qr-box">Loading QR…</div>
      <div id="mobile-url" class="mono-box">Detecting LAN IP…</div>
      <div class="fp-box">
        <small>Expected CA SHA-256 Fingerprint (verify on phone before trusting)</small>
        <div id="ca-fp" class="fp-val">Start mitmproxy to generate CA cert</div>
      </div>
    </div>

    <div style="display:flex;flex-direction:column;gap:16px;">
      <div class="card">
        <h2 id="proxy-title">2. Wi-Fi Proxy Settings</h2>
        <p class="hint" id="proxy-hint"></p>
        <div class="kv-row">
          <div class="kv">
            <div><small>Server</small><strong id="lan-ip">Detecting…</strong></div>
            <button class="btn ghost" data-copy-id="lan-ip">Copy</button>
          </div>
          <div class="kv">
            <div><small>Port</small><strong id="proxy-port">{{.ProxyPort}}</strong></div>
            <button class="btn ghost" data-copy-id="proxy-port">Copy</button>
          </div>
        </div>
        <ol id="platform-steps" class="steps"></ol>
        <div id="platform-note" class="note"></div>
      </div>

      <div class="card">
        <h2 id="verify-title">3. Live Phone Verification</h2>
        <p class="hint" id="verify-hint">Updates automatically as you finish each step on your phone.</p>
        <div class="vlist">
          <div id="v-lan" class="vrow active"><div class="dot">1</div><div><div class="vtitle">Waiting for phone to open QR page…</div><div class="vdet">Scan the QR code on the left (or enable Android USB proxy below)</div></div></div>
          <div id="v-ca" class="vrow"><div class="dot">2</div><div><div class="vtitle">CA Certificate Trust</div><div class="vdet">Verified cryptographically via local HTTPS probe</div></div></div>
          <div id="v-proxy" class="vrow"><div class="dot">3</div><div><div class="vtitle">Traffic Routing Through mitmproxy</div><div class="vdet">Observed live in mitmweb flows &amp; events</div></div></div>
        </div>
        <div id="open-web-wrap" style="margin-top:14px;display:none;">
          <a id="open-web-link" class="btn green" target="_blank" rel="noopener">Open Flows in mitmweb →</a>
        </div>
      </div>
    </div>
  </div>

  <div class="card" style="margin-top:18px;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:6px;">
      <h2 style="margin:0;">Device Registry (iPhone &amp; Android)</h2>
      <div id="registry-counts" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
    </div>
    <p class="hint" id="devices-hint">Per-device state strictly separated by platform — click any device to inspect its verification status above.</p>
    <div id="devices-container" class="devices-bar">Checking connected devices…</div>
  </div>
</div>
<div id="toast" class="toast"></div>

<script>
const CSRF = {{.CSRFToken}};
let currentPlatform = {{.InitialPlatform}};
let selectedDeviceID = {{.InitialDeviceID}};
let lastStatus = null;
let pollSeq = 0;

function setPlatform(p, keepDevice) {
  currentPlatform = (p === 'android') ? 'android' : 'ios';
  if (!keepDevice) {
    selectedDeviceID = '';
  }
  document.getElementById('tab-ios').classList.toggle('active', currentPlatform === 'ios');
  document.getElementById('tab-android').classList.toggle('active', currentPlatform === 'android');
  renderPlatformInstructions();
  if (lastStatus) {
    // Use server-computed per-device or per-platform verification (no duplicated JS state machine).
    let nextVer = (lastStatus.verification_by_platform && lastStatus.verification_by_platform[currentPlatform]) || { platform: currentPlatform };
    if (selectedDeviceID) {
      const exact = (lastStatus.devices || []).find(d => d.id === selectedDeviceID && d.platform === currentPlatform);
      if (exact && exact.verification) nextVer = exact.verification;
    }
    renderDynamic(Object.assign({}, lastStatus, { verification: nextVer }));
  }
  pollStatus();
}

function renderPlatformInstructions() {
  const qrTitle = document.getElementById('qr-title');
  const proxyTitle = document.getElementById('proxy-title');
  const proxyHint = document.getElementById('proxy-hint');
  const steps = document.getElementById('platform-steps');
  const note = document.getElementById('platform-note');
  if (currentPlatform === 'ios') {
    qrTitle.textContent = '1. Scan QR with iPhone Camera';
    proxyTitle.textContent = '2. iPhone Setup Checklist';
    proxyHint.textContent = 'Scan QR in Safari to download raw .pem CA cert, verify the SHA-256 fingerprint, trust it once, then set Wi-Fi Manual Proxy.';
    steps.innerHTML =
      '<li>Tap <strong>Download CA Cert (.pem)</strong> on iPhone → tap <strong>Allow</strong>.</li>' +
      '<li>Open <strong>Settings → Profile Downloaded → More Details</strong> (verify SHA-256 fingerprint matches left card) → <strong>Install</strong>.</li>' +
      '<li><strong>Crucial:</strong> Open <strong>Settings → General → About → Certificate Trust Settings</strong> → toggle <strong>mitmproxy</strong> ON.</li>' +
      '<li>Open <strong>Settings → Wi-Fi → ⓘ → Configure Proxy → Manual</strong> → enter Server &amp; Port → <strong>Save</strong>.</li>';
    note.innerHTML = '<strong>iOS note:</strong> Apple sandboxes Wi-Fi proxy &amp; Full Trust toggles from CLI tools, so live checks below verify both automatically. Remember to set <em>Configure Proxy → Off</em> when done.<br><strong>LAN security:</strong> LAN mode lets devices on your local Wi-Fi proxy through this computer (host loopback services &amp; mitmweb are blocked for LAN clients). Turn off LAN mode on untrusted/public Wi-Fi.';
  } else {
    qrTitle.textContent = '1. Scan QR with Android Camera';
    proxyTitle.textContent = '2. Android Physical Device Setup';
    proxyHint.textContent = 'Plugged in via USB? Use 1-click USB Proxy & Push CA Cert below (works even without Wi-Fi LAN!). Or use Wi-Fi Manual Proxy.';
    steps.innerHTML =
      '<li><strong>CA Cert:</strong> Tap <strong>Download CA Cert (.crt)</strong> on phone (or click <strong>Push CA Cert</strong> below), verify SHA-256 fingerprint, then install via <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.</li>' +
      '<li><strong>Fastest (USB):</strong> Click <strong>Enable USB Proxy</strong> on your connected Android device below (<code>adb reverse</code> + <code>http_proxy</code>, no root needed). <strong>Important:</strong> disable USB proxy before unplugging or rebooting (or reconnect and click Disable Proxy if internet stops).</li>' +
      '<li><strong>Or Wi-Fi Manual:</strong> <strong>Settings → Network &amp; internet → Wi-Fi ⚙ → Edit ✎ → Advanced → Proxy → Manual</strong> → enter Server &amp; Port → <strong>Save</strong>.</li>';
    note.innerHTML = '<strong>Android 7+ note:</strong> Chrome/browsers and debug builds with <code>network_security_config</code> trust User CAs. Stock release apps ignore User CAs unless rooted (use a Google APIs emulator for system CA injection).<br><strong>LAN security:</strong> When using Wi-Fi LAN mode, host loopback services &amp; mitmweb are blocked for LAN clients; turn off LAN mode on untrusted/public Wi-Fi.';
  }
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3500);
}

function copyText(id, btn) {
  const txt = document.getElementById(id).textContent.trim();
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(() => {
      const old = btn.textContent;
      btn.textContent = 'Copied ✓';
      setTimeout(() => btn.textContent = old, 1400);
    });
  }
}

async function postAction(path) {
  try {
    const res = await fetch(path, { method: 'POST', headers: { 'X-MC-Token': CSRF } });
    const data = await res.json();
    showToast(data.message || (data.ok ? 'Done' : 'Failed'));
    await pollStatus();
  } catch (e) {
    showToast('Action failed: ' + e);
  }
}

function esc(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function setVRow(id, state, icon, title, det) {
  const el = document.getElementById(id);
  el.className = 'vrow ' + state;
  el.querySelector('.dot').textContent = icon;
  el.querySelector('.vtitle').textContent = title;
  el.querySelector('.vdet').textContent = det;
}

document.addEventListener('click', (ev) => {
  const tab = ev.target.closest('[data-platform]');
  if (tab) { setPlatform(tab.dataset.platform, false); return; }

  const cp = ev.target.closest('[data-copy-id]');
  if (cp) { copyText(cp.dataset.copyId, cp); return; }

  const act = ev.target.closest('[data-action]');
  if (act) {
    ev.stopPropagation();
    const kind = act.dataset.action;
    const serial = act.dataset.serial || '';
    if (kind === 'start-mitm') postAction('/api/host/start-mitm');
    else if (kind === 'enable-lan') postAction('/api/host/enable-lan');
    else if (kind === 'android-usb') postAction('/api/android/enable-usb-proxy?serial=' + encodeURIComponent(serial));
    else if (kind === 'android-off') postAction('/api/android/disable-proxy?serial=' + encodeURIComponent(serial));
    else if (kind === 'android-cert') postAction('/api/android/push-cert?serial=' + encodeURIComponent(serial));
    return;
  }

  const card = ev.target.closest('[data-select-device]');
  if (card) {
    const devID = card.dataset.selectDevice || '';
    const devPlat = card.dataset.selectPlatform || '';
    selectedDeviceID = devID;
    if (devPlat === 'ios' || devPlat === 'android') {
      setPlatform(devPlat, true);
    } else {
      pollStatus();
    }
  }
});

function renderDynamic(st) {
  const expiredBanner = document.getElementById('session-expired-banner');
  if (st.desktop_authorized === false) {
    expiredBanner.style.display = 'block';
    return;
  }
  expiredBanner.style.display = 'none';

  const pills = [];
  if (st.mitm_running) {
    pills.push('<span class="pill ok">✓ mitmproxy Running</span>');
  } else {
    pills.push('<span class="pill warn">✗ mitmproxy Stopped</span><button class="btn" data-action="start-mitm">Start mitmproxy</button>');
  }
  if (st.mitm_listening_lan) {
    pills.push('<span class="pill ok">✓ LAN: ' + esc(st.lan_ip || '0.0.0.0') + ':' + esc(st.proxy_port) + '</span>');
  } else if (st.profile_pins_host) {
    pills.push('<span class="pill warn">⚠ Active profile pins listen_host/mode</span>');
  } else {
    pills.push('<span class="pill warn">✗ LAN Mode Off (127.0.0.1 only)</span><button class="btn" data-action="enable-lan">Enable LAN Mode</button>');
  }
  pills.push(st.cert_ready ? '<span class="pill ok">✓ CA Cert Ready</span>' : '<span class="pill warn">✗ CA Cert Missing (start mitmproxy)</span>');
  if (st.mitm_running && !st.telemetry_available) {
    pills.push('<span class="pill warn">ℹ Headless mitmdump / custom web UI — live traffic auto-detect unavailable</span>');
  }
  document.getElementById('host-pills').innerHTML = pills.join('');

  document.getElementById('devices-hint').innerHTML = st.host_os === 'darwin'
    ? 'Direct USB status (macOS <code>devicectl</code> for iPhone, <code>adb</code> for Android) combined with live <code>mitmweb</code> telemetry.'
    : 'Direct USB status (<code>adb</code> for Android) combined with live <code>mitmweb</code> telemetry (iPhone connects over Wi-Fi QR).';

  const qr = (currentPlatform === 'android') ? st.qr_android : st.qr_ios;
  const murl = (currentPlatform === 'android') ? st.mobile_url_android : st.mobile_url_ios;
  if (qr) document.getElementById('qr-box').innerHTML = qr;
  document.getElementById('mobile-url').textContent = murl || 'Unavailable';
  document.getElementById('lan-ip').textContent = st.lan_ip || 'No LAN IP';
  document.getElementById('ca-fp').textContent = st.ca_fingerprint || 'Start mitmproxy first to generate CA cert';

  const v = st.verification || {};
  const platLabel = currentPlatform === 'android' ? 'Android' : 'iPhone';
  const vTitle = document.getElementById('verify-title');
  const vHint = document.getElementById('verify-hint');
  if (v.device_name) {
    vTitle.textContent = '3. Live Verification — ' + v.device_name;
    vHint.textContent = 'Scoped to this ' + platLabel + ' device (click another device card below to switch).';
  } else {
    vTitle.textContent = '3. Live ' + platLabel + ' Verification';
    vHint.textContent = v.ambiguous_multi_device
      ? 'Multiple ' + platLabel + ' devices are active — click a device card below to inspect its verification status.'
      : 'Updates automatically as you finish each step on your ' + platLabel + '.';
  }

  if (v.ambiguous_multi_device) {
    setVRow('v-lan', 'active', '1', '1. Select an Active ' + platLabel + ' Below', 'Multiple ' + platLabel + ' devices detected; click one in the registry below to view its status');
  } else if (v.lan_ok) {
    setVRow('v-lan', 'ok', '✓', '1. ' + platLabel + ' Connected', v.client_ip ? ('Reached host from ' + v.client_ip) : (currentPlatform === 'android' ? 'Connected via USB proxy / host' : 'Reached host via proxy'));
  } else {
    setVRow('v-lan', 'active', '1', '1. Waiting for ' + platLabel + ' to Scan QR…', currentPlatform === 'android' ? 'Scan the QR code on the left or enable Android USB proxy below' : 'Point your iPhone camera at the QR code on the left');
  }
  if (v.ca_trusted) {
    setVRow('v-ca', 'ok', '✓', '2. CA Certificate Trusted', 'Verified live via HTTPS probe / decrypted TLS');
  } else if (v.tls_error) {
    setVRow('v-ca', 'warn', '!', '2. CA Untrusted — Enable Trust on ' + platLabel, currentPlatform === 'ios' ? 'Settings → General → About → Certificate Trust Settings → mitmproxy ON' : 'Settings → Security → Install CA certificate (User CA)');
  } else {
    setVRow('v-ca', v.lan_ok ? 'active' : '', '2', '2. CA Certificate Trust', 'Download, verify fingerprint & trust mitmproxy CA on the ' + platLabel);
  }
  if (!st.telemetry_available && st.mitm_running) {
    setVRow('v-proxy', '', 'ℹ', '3. Live Traffic Auto-Detect Unavailable', 'Running mitmdump or non-default mitmweb config; verify traffic directly in mitmproxy logs');
  } else if (v.proxy_ok && !v.tls_error) {
    setVRow('v-proxy', 'ok', '✓', v.proxy_https_ok ? '3. Proxy Traffic Verified (HTTPS ✓)' : '3. Proxy Traffic Verified', 'Active flows observed in mitmweb' + (v.client_ip ? ' from ' + v.client_ip : ''));
  } else if (v.tls_error) {
    setVRow('v-proxy', 'warn', '!', '3. Proxy Active — HTTPS Blocked by Untrusted CA', v.tls_error_detail || 'TLS handshake failed; complete Step 2 trust toggle');
  } else {
    setVRow('v-proxy', v.ca_trusted ? 'active' : '', '3', '3. Traffic Routing Through mitmproxy', 'Configure proxy on ' + platLabel + ' to ' + (st.lan_ip || '<LAN IP>') + ':' + st.proxy_port);
  }

  const webWrap = document.getElementById('open-web-wrap');
  if (st.web_ui_available && st.web_ui_url) {
    document.getElementById('open-web-link').href = st.web_ui_url;
    webWrap.style.display = 'block';
  } else {
    webWrap.style.display = 'none';
  }

  const allDevs = st.devices || [];
  const iosDevs = allDevs.filter(d => d.platform === 'ios');
  const androidDevs = allDevs.filter(d => d.platform === 'android');
  const otherDevs = allDevs.filter(d => d.platform !== 'ios' && d.platform !== 'android');

  document.getElementById('registry-counts').innerHTML =
    '<span class="pill ' + (iosDevs.length > 0 ? 'info' : '') + '">📱 iOS: ' + iosDevs.length + '</span>' +
    '<span class="pill ' + (androidDevs.length > 0 ? 'info' : '') + '">🤖 Android: ' + androidDevs.length + '</span>';

  const activeDevID = selectedDeviceID || v.device_id || '';
  const renderDeviceCard = (dev) => {
    const isSelected = activeDevID && dev.id === activeDevID;
    const icon = dev.platform === 'ios' ? '📱' : (dev.platform === 'android' ? '🤖' : '🌐');
    const meta = [];
    let actions = '';
    const dv = dev.verification || {};

    if (dev.ios) {
      const d = dev.ios;
      meta.push(esc(d.platform || 'iOS') + ' ' + esc(d.os_version || ''));
      meta.push(d.transport === 'wired' ? 'USB' : 'Wi-Fi');
      if (d.ca_profile_checked) {
        actions += d.ca_profile_installed ? '<span class="pill ok">CA Profile ✓</span>' : '<span class="pill warn">CA Profile ✗</span>';
      } else if (!d.supports_profile_query) {
        actions += '<span class="pill">CA Profile: USB or QR</span>';
      } else {
        actions += '<span class="pill">CA Profile: Checking…</span>';
      }
    } else if (dev.android) {
      const d = dev.android;
      const online = d.state === 'device';
      const usbTarget = '127.0.0.1:' + st.proxy_port;
      const usbOn = d.proxy_enabled && d.usb_reverse_active && d.proxy_value === usbTarget;
      const usbStale = online && d.proxy_enabled && !d.usb_reverse_active && d.proxy_value === usbTarget;
      meta.push('Android ' + esc(d.android_version || ''));
      meta.push(esc(d.serial));
      actions += !online ? '<span class="pill warn">' + esc(d.state) + '</span>' :
        usbOn ? '<span class="pill ok">USB Proxy ✓ Active</span>' :
        usbStale ? '<span class="pill warn">⚠ Stale USB Proxy (tunnel lost — no internet)</span>' :
        d.proxy_enabled ? '<span class="pill info">Proxy: ' + esc(d.proxy_value) + '</span>' :
        '<span class="pill">Proxy: Off</span>';
      if (online) {
        if (usbStale) {
          actions += '<button class="btn" data-action="android-usb" data-serial="' + esc(d.serial) + '">Re-enable USB Proxy</button>';
          actions += '<button class="btn ghost" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button>';
        } else if (!usbOn) {
          actions += '<button class="btn" data-action="android-usb" data-serial="' + esc(d.serial) + '">Enable USB Proxy</button>';
          if (d.proxy_enabled || d.usb_reverse_active) {
            actions += '<button class="btn ghost" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button>';
          }
        } else {
          actions += '<button class="btn ghost" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button>';
        }
        actions += '<button class="btn ghost" data-action="android-cert" data-serial="' + esc(d.serial) + '">Push CA Cert</button>';
      }
    } else {
      meta.push(esc((dev.platform || 'device').toUpperCase()));
      meta.push('Wi-Fi');
    }

    if (dev.ip) meta.push(esc(dev.ip));
    if (dev.session_sid || dv.lan_ok) {
      actions += '<span class="pill info">QR Registered ✓</span>';
    }
    if (dv.ca_trusted && !dev.traffic) {
      actions += '<span class="pill ok">CA Trusted ✓</span>';
    }
    if (dev.traffic) {
      meta.push(dev.traffic.flow_count + ' flows');
      const cls = dev.traffic.state === 'https_ok' ? 'ok' : (dev.traffic.state === 'https_untrusted' ? 'warn' : 'info');
      const lbl = dev.traffic.state === 'https_ok' ? 'HTTPS ✓' : (dev.traffic.state === 'https_untrusted' ? '⚠ HTTPS Untrusted' : 'HTTP only');
      actions += '<span class="pill ' + cls + '">' + lbl + '</span>';
    } else if (dev.shared_usb) {
      actions += '<span class="pill info">Shared USB Loopback</span>';
    }

    return '<div class="dev-card' + (isSelected ? ' selected' : '') + '" data-select-device="' + esc(dev.id) + '" data-select-platform="' + esc(dev.platform) + '">' +
      '<div><strong>' + icon + ' ' + esc(dev.name || dev.display_name || dev.id) + '</strong> <span style="color:var(--muted);font-size:12px;">' + meta.filter(Boolean).join(' · ') + '</span></div>' +
      '<div class="dev-actions">' + actions + '</div></div>';
  };

  const renderGroup = (title, platKey, list, emptyMsg, extraHTML) => {
    const isActive = currentPlatform === platKey;
    const body = list.length > 0
      ? list.map(renderDeviceCard).join('')
      : '<div class="reg-empty">' + emptyMsg + '</div>';
    return '<div class="reg-group' + (isActive ? ' active-group' : '') + '">' +
      '<div class="reg-group-head"><span>' + title + ' (' + list.length + ')</span>' +
      (isActive ? '<span style="font-size:11px;color:var(--sky);font-weight:600;">Active Tab</span>' : '') +
      '</div>' + body + (extraHTML || '') + '</div>';
  };

  // If 2+ USB Android devices share 127.0.0.1, attach the aggregate USB client card inside Android group.
  let androidExtra = '';
  const usbAggregate = (st.active_clients || []).find(c => c.usb_reverse && !allDevs.some(d => d.traffic && d.traffic.usb_reverse));
  if (usbAggregate) {
    const cls = usbAggregate.state === 'https_ok' ? 'ok' : (usbAggregate.state === 'https_untrusted' ? 'warn' : 'info');
    const lbl = usbAggregate.state === 'https_ok' ? 'HTTPS ✓' : (usbAggregate.state === 'https_untrusted' ? '⚠ HTTPS Untrusted' : 'HTTP only');
    androidExtra = '<div class="dev-card"><div><strong>🌐 Shared Android USB Traffic (127.0.0.1)</strong> <span style="color:var(--muted);font-size:12px;">' + usbAggregate.flow_count + ' flows</span></div><div class="dev-actions"><span class="pill ' + cls + '">' + lbl + '</span></div></div>';
  }

  const iosGroup = renderGroup(
    '📱 iPhone / iOS Registry',
    'ios',
    iosDevs,
    'No iPhones connected via USB or registered via QR yet. Scan the iPhone QR code above to register.'
  );
  const androidGroup = renderGroup(
    '🤖 Android Registry',
    'android',
    androidDevs,
    'No Android devices connected via USB (adb) or registered via QR yet. Plug in via USB debugging or scan the Android QR code above.',
    androidExtra
  );

  const sections = currentPlatform === 'android' ? [androidGroup, iosGroup] : [iosGroup, androidGroup];
  if (otherDevs.length > 0) {
    sections.push(renderGroup('🌐 Other LAN Clients', 'unknown', otherDevs, ''));
  }
  document.getElementById('devices-container').innerHTML = sections.join('');
}

async function pollStatus() {
  const seq = ++pollSeq;
  try {
    let url = '/api/status?platform=' + encodeURIComponent(currentPlatform);
    if (selectedDeviceID) url += '&device_id=' + encodeURIComponent(selectedDeviceID);
    const res = await fetch(url, { cache: 'no-store' });
    const st = await res.json();
    if (seq !== pollSeq) return; // Discard stale response after a quick tab/device switch.
    lastStatus = st;
    renderDynamic(st);
  } catch (e) {}
}

setPlatform(currentPlatform, !!selectedDeviceID);
setInterval(pollStatus, 2000);
</script>
</body>
</html>`))

var mobileSetupTmpl = template.Must(template.New("mobile").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>mitmproxy Setup</title>
<style>
  :root {
    --bg: #0b101d; --card: #141c2f; --card2: #0f172a; --border: #2c3a57;
    --text: #f8fafc; --muted: #94a3b8; --blue: #2563eb;
    --green: #22c55e; --green-bg: #052e16; --amber: #f59e0b; --amber-bg: #451a03;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--text); padding: 16px 14px 40px; max-width: 520px; margin-left: auto; margin-right: auto; }
  .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 8px; }
  h1 { margin: 0; font-size: 19px; }
  .tabs { display: inline-flex; background: #1e293b; border: 1px solid var(--border); border-radius: 9px; padding: 2px; }
  .tab { border: none; background: transparent; color: var(--muted); padding: 6px 12px; border-radius: 7px; font-weight: 600; font-size: 12.5px; cursor: pointer; }
  .tab.active { background: var(--blue); color: #fff; }
  .pills { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 14px; }
  .pill { text-align: center; padding: 8px 6px; border-radius: 10px; font-size: 12px; font-weight: 700; background: #1e293b; border: 1px solid var(--border); color: var(--muted); }
  .pill.ok { background: var(--green-bg); border-color: var(--green); color: #86efac; }
  .pill.warn { background: var(--amber-bg); border-color: var(--amber); color: #fde68a; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 15px; margin-bottom: 13px; }
  .card.ok { background: var(--green-bg); border-color: var(--green); }
  .card h2 { margin: 0 0 8px; font-size: 15px; }
  .btn { display: block; width: 100%; text-align: center; padding: 13px 16px; border-radius: 11px; border: none; background: var(--blue); color: #fff; font-weight: 700; font-size: 15px; text-decoration: none; cursor: pointer; margin-bottom: 10px; }
  .btn.green { background: #16a34a; }
  ol { margin: 6px 0 0; padding-left: 18px; color: #cbd5e1; font-size: 13.5px; line-height: 1.55; }
  li { margin-bottom: 6px; }
  strong { color: #fff; }
  .warn-text { color: #fde68a; }
  .copy-row { display: flex; gap: 8px; align-items: center; margin-bottom: 8px; }
  .mono-input { flex: 1; background: var(--card2); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 15px; font-weight: 700; width: 100%; }
  .copy-btn { border: none; border-radius: 9px; padding: 10px 14px; background: var(--blue); color: #fff; font-weight: 700; font-size: 13px; cursor: pointer; flex-shrink: 0; }
  .fp { margin: 8px 0 10px; padding: 8px 10px; border-radius: 9px; background: var(--card2); border: 1px solid var(--border); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #cbd5e1; word-break: break-all; }
  .fp small { display: block; font-family: -apple-system, sans-serif; color: #94a3b8; font-size: 11px; margin-bottom: 3px; }
  .diag { margin-top: 8px; padding: 10px 12px; border-radius: 10px; font-size: 12.5px; line-height: 1.45; display: none; }
  .diag.warn { display: block; background: var(--amber-bg); border: 1px solid var(--amber); color: #fef3c7; }
  .diag.ok { display: block; background: var(--green-bg); border: 1px solid var(--green); color: #dcfce7; }
  .foot { font-size: 12px; color: var(--muted); line-height: 1.45; }
</style>
</head>
<body>
  <div class="top">
    <h1>⚡ Phone Proxy Setup</h1>
    <div class="tabs">
      <button id="m-ios" class="tab" data-plat="ios">iPhone</button>
      <button id="m-android" class="tab" data-plat="android">Android</button>
    </div>
  </div>

  <div class="pills">
    <div id="p-lan" class="pill">○ LAN</div>
    <div id="p-ca" class="pill">○ CA Trust</div>
    <div id="p-proxy" class="pill">○ Proxy</div>
  </div>

  <div id="card-step1" class="card">
    <h2>Step 1 — Install &amp; Trust CA Cert</h2>
    <a id="ca-btn" class="btn" href="/ca/mitmproxy-ca-cert.pem">Download CA Cert (.pem)</a>
    {{if .CAFingerprint}}
    <div class="fp"><small>Verify SHA-256 matches your computer before trusting:</small>{{.CAFingerprint}}</div>
    {{end}}
    <ol id="ca-steps"></ol>
  </div>

  <div id="card-step2" class="card">
    <h2>Step 2 — Configure Proxy</h2>
    <div class="copy-row">
      <input class="mono-input" id="m-host" value="{{.ServerHost}}" readonly aria-label="Proxy Server">
      <button class="copy-btn" data-copy="m-host">Copy</button>
    </div>
    <div class="copy-row">
      <input class="mono-input" id="m-port" value="{{.ProxyPort}}" readonly aria-label="Proxy Port">
      <button class="copy-btn" data-copy="m-port">Copy</button>
    </div>
    <ol id="proxy-steps"></ol>
  </div>

  <div class="card">
    <h2>Step 3 — Live Verification</h2>
    <button id="verify-btn" class="btn green" data-verify="1">Run Live Verification Check</button>
    <div id="diag-box" class="diag"></div>
    <p class="foot" id="teardown-note" style="margin:10px 0 0;"></p>
  </div>

<script>
let SID = {{.SID}};
const SERVER_HOST = {{.ServerHost}};
const TLS_PORT = {{.TLSProbePort}};
let plat = {{.Platform}};
let checkInFlight = false;
let lastCheckAt = 0;

function setPlat(p) {
  plat = (p === 'android') ? 'android' : 'ios';
  document.getElementById('m-ios').classList.toggle('active', plat === 'ios');
  document.getElementById('m-android').classList.toggle('active', plat === 'android');
  const caBtn = document.getElementById('ca-btn');
  const caSteps = document.getElementById('ca-steps');
  const proxySteps = document.getElementById('proxy-steps');
  const tear = document.getElementById('teardown-note');
  if (plat === 'ios') {
    caBtn.href = '/ca/mitmproxy-ca-cert.pem';
    caBtn.textContent = 'Download CA Cert (.pem)';
    caSteps.innerHTML =
      '<li>Tap <strong>Allow</strong> when Safari asks to download a profile.</li>' +
      '<li>Open <strong>Settings → Profile Downloaded → More Details</strong> (confirm SHA-256 fingerprint matches your computer) → <strong>Install</strong>.</li>' +
      '<li class="warn-text"><strong>Required:</strong> Open <strong>Settings → General → About → Certificate Trust Settings</strong> → toggle <strong>mitmproxy</strong> ON.</li>';
    proxySteps.innerHTML =
      '<li>Open <strong>Settings → Wi-Fi</strong> and tap <strong>ⓘ</strong> next to your Wi-Fi network.</li>' +
      '<li>Scroll to <strong>Configure Proxy → Manual</strong>, paste Server &amp; Port, tap <strong>Save</strong>.</li>';
    tear.textContent = 'When finished: Settings → Wi-Fi → ⓘ → Configure Proxy → Off (or internet stops when mitmproxy closes).';
  } else {
    caBtn.href = '/ca/mitmproxy-ca-cert.crt';
    caBtn.textContent = 'Download CA Cert (.crt)';
    caSteps.innerHTML =
      '<li>Download saves <code>mitmproxy-ca-cert.crt</code> to Downloads.</li>' +
      '<li>Open <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong> and pick the downloaded file (verify SHA-256 matches your computer).</li>' +
      '<li class="warn-text"><strong>Android 7+ note:</strong> Chrome/browsers &amp; debug apps with <code>network_security_config</code> trust User CAs; stock release apps ignore User CAs without root.</li>';
    proxySteps.innerHTML =
      '<li><strong>Fastest (USB):</strong> Click <strong>Enable USB Proxy</strong> in mitmproxy-controller on your computer (uses <code>adb reverse</code>, no Wi-Fi editing needed).</li>' +
      '<li><strong>Or Wi-Fi:</strong> <strong>Settings → Network &amp; internet → Wi-Fi ⚙ → Edit ✎ → Advanced → Proxy → Manual</strong> → paste Server &amp; Port → <strong>Save</strong>.</li>';
    tear.textContent = '⚠ When finished: disable USB proxy from your computer BEFORE unplugging or rebooting (or reconnect USB and click Disable Proxy if internet stops), or set Wi-Fi Proxy → None.';
  }
}

function copyField(inputId, btn) {
  const input = document.getElementById(inputId);
  const txt = input.value;
  const done = () => {
    btn.textContent = 'Copied ✓';
    setTimeout(() => btn.textContent = 'Copy', 1400);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(input, done));
    return;
  }
  fallbackCopy(input, done);
}

function fallbackCopy(input, onSuccess) {
  try {
    input.focus();
    input.select();
    input.setSelectionRange(0, input.value.length);
    if (document.execCommand && document.execCommand('copy')) {
      onSuccess();
      return;
    }
  } catch (e) {}
  input.focus();
  input.select();
}

function makeFreshNonce() {
  const arr = new Uint8Array(8);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}

async function fetchWithTimeout(url, opts, ms) {
  const ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), ms) : null;
  try {
    return await fetch(url, Object.assign({}, opts, ctrl ? { signal: ctrl.signal } : {}));
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function runChecks(manual) {
  const now = Date.now();
  if (checkInFlight || (!manual && now - lastCheckAt < 1000)) return;
  checkInFlight = true;
  lastCheckAt = now;
  const btn = document.getElementById('verify-btn');
  btn.textContent = 'Checking…';

  try {
    const nonce = makeFreshNonce();

    // 1. Verify LAN reachability & adopt canonical SID (handles mid-setup DHCP IP changes)
    let lanOK = false;
    try {
      const pr = await fetchWithTimeout('/api/ping?sid=' + encodeURIComponent(SID) + '&p=' + encodeURIComponent(plat), { cache: 'no-store' }, 3000);
      if (pr.ok) {
        lanOK = true;
        try {
          const pingData = await pr.json();
          if (pingData && pingData.sid) SID = pingData.sid;
        } catch (e) {}
      }
    } catch (e) {}

    const pLan = document.getElementById('p-lan');
    pLan.className = 'pill ' + (lanOK ? 'ok' : 'warn');
    pLan.textContent = lanOK ? '✓ LAN' : '⚠ LAN Fail';

    // 2. Direct HTTPS CA-trust probe (works before proxy is configured)
    let caTrustedDirect = false;
    if (TLS_PORT && TLS_PORT !== '0') {
      try {
        const r = await fetchWithTimeout('https://' + SERVER_HOST + ':' + TLS_PORT + '/api/tls-check?sid=' + encodeURIComponent(SID) + '&nonce=' + encodeURIComponent(nonce), { mode: 'cors', cache: 'no-store' }, 3000);
        if (r.ok) caTrustedDirect = true;
      } catch (e) {}
    }

    // 3. Proxy routing & HTTPS interception probe using fresh nonce + session ID:
    //    - http://mitmproxy-verify.invalid/ never resolves on public DNS (no nonce leak when unproxied)
    //    - https://mitm.it/ is handled locally by mitmproxy when proxied (proves both proxy + HTTPS trust)
    const probeQ = '?mc_probe=' + encodeURIComponent(nonce) + '&mc_sid=' + encodeURIComponent(SID);
    await Promise.allSettled([
      fetchWithTimeout('http://mitmproxy-verify.invalid/' + probeQ, { mode: 'no-cors', cache: 'no-store' }, 2500),
      fetchWithTimeout('https://mitm.it/' + probeQ, { mode: 'no-cors', cache: 'no-store' }, 2500),
    ]);

    await new Promise(r => setTimeout(r, 450));
    const res = await fetchWithTimeout('/api/status?sid=' + encodeURIComponent(SID) + '&nonce=' + encodeURIComponent(nonce), { cache: 'no-store' }, 3500);
    const st = await res.json();
    const v = st.verification || {};
    const caOK = caTrustedDirect || v.ca_trusted;
    const proxyOK = v.proxy_ok;

    const pCA = document.getElementById('p-ca');
    pCA.className = 'pill ' + (caOK ? 'ok' : (v.tls_error ? 'warn' : ''));
    pCA.textContent = caOK ? '✓ CA Trust' : (v.tls_error ? '⚠ Untrusted' : '○ CA Trust');

    const pPrx = document.getElementById('p-proxy');
    if (st.mitm_running && !st.telemetry_available) {
      pPrx.className = 'pill';
      pPrx.textContent = 'ℹ mitmdump';
    } else {
      pPrx.className = 'pill ' + (proxyOK && !v.tls_error ? 'ok' : (v.tls_error ? 'warn' : ''));
      pPrx.textContent = proxyOK && !v.tls_error ? '✓ Proxy' : (v.tls_error ? '⚠ TLS Fail' : '○ Proxy');
    }

    document.getElementById('card-step1').className = 'card' + (caOK ? ' ok' : '');
    const diag = document.getElementById('diag-box');
    if (caOK && proxyOK && !v.tls_error) {
      diag.className = 'diag ok';
      diag.textContent = '✓ All checks passed! Force-restart target apps on your phone to capture HTTPS traffic in mitmweb.';
    } else if (v.tls_error || (proxyOK && !caOK)) {
      diag.className = 'diag warn';
      diag.textContent = plat === 'ios'
        ? '⚠ Proxy is routing, but HTTPS CA is not trusted yet. Go to Settings → General → About → Certificate Trust Settings and toggle mitmproxy ON.'
        : '⚠ Proxy is routing, but CA certificate is not trusted yet. Install mitmproxy-ca-cert.crt via Settings → Security → Install a certificate → CA certificate.';
    } else if (!st.mitm_running) {
      diag.className = 'diag warn';
      diag.textContent = '⚠ Host mitmproxy is stopped. Click Start mitmproxy on your computer.';
    } else if (!st.telemetry_available) {
      diag.className = 'diag warn';
      diag.textContent = (caOK ? '✓ CA is trusted! ' : '') + 'Host is running headless mitmdump or custom web UI, so live proxy auto-detection is unavailable — check captured logs directly.';
    } else if (!st.mitm_listening_lan && plat === 'ios') {
      diag.className = 'diag warn';
      diag.textContent = '⚠ Host LAN mode is off (localhost only). Enable LAN Mode on your computer so your iPhone can reach mitmproxy.';
    } else if (!st.mitm_listening_lan && plat === 'android') {
      diag.className = 'diag warn';
      diag.textContent = '⚠ Host LAN mode is off for Wi-Fi proxy. Enable LAN Mode on your computer — or click Enable USB Proxy (adb reverse) if plugged in via USB.';
    } else if (caOK && !proxyOK) {
      diag.className = 'diag warn';
      diag.textContent = '✓ CA is trusted! Now complete Step 2 (Configure Proxy) and tap Run Live Verification Check again.';
    } else {
      diag.className = 'diag warn';
      diag.textContent = 'Complete Step 1 (Install & Trust CA) and Step 2 (Configure Proxy), then return here — checks run automatically.';
    }
  } catch (e) {
    const diag = document.getElementById('diag-box');
    diag.className = 'diag warn';
    diag.textContent = 'Unable to reach host setup server — confirm same Wi-Fi and check firewall.';
  } finally {
    checkInFlight = false;
    btn.textContent = 'Run Live Verification Check';
  }
}

document.addEventListener('click', (ev) => {
  const tab = ev.target.closest('[data-plat]');
  if (tab) { setPlat(tab.dataset.plat); return; }
  const cp = ev.target.closest('[data-copy]');
  if (cp) { copyField(cp.dataset.copy, cp); return; }
  if (ev.target.closest('[data-verify]')) { runChecks(true); }
});

setPlat(plat);
runChecks(false);
document.addEventListener('visibilitychange', () => { if (!document.hidden) runChecks(false); });
window.addEventListener('focus', () => runChecks(false));
</script>
</body>
</html>`))
