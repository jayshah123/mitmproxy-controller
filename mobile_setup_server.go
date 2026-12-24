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

var (
	validHexTokenRe  = regexp.MustCompile(`^[0-9a-f]{12,32}$`)
	validAttemptIDRe = regexp.MustCompile(`^[0-9a-f]{8,32}$`)
)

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
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/ping", s.handleMobilePing)
	mux.HandleFunc("/api/status", s.handleStatusJSON)
	mux.HandleFunc("/api/host/self-check", s.handleHostSelfCheck)
	mux.HandleFunc("/api/host/select-lan", s.handleHostSelectLAN)
	mux.HandleFunc("/api/host/start-mitm", s.handleHostStartMitm)
	mux.HandleFunc("/api/host/enable-lan", s.handleHostEnableLAN)
	mux.HandleFunc("/api/ios/open-setup", s.handleIOSOpenSetup)
	mux.HandleFunc("/api/android/open-setup", s.handleAndroidOpenSetup)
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
	return s.MobileURLWithAttempt(lanIP, platform, "")
}

func (s *mobileSetupServer) MobileURLWithAttempt(lanIP, platform, attemptID string) string {
	host := strings.TrimSpace(lanIP)
	if host == "" || isLoopbackIPString(host) {
		return ""
	}
	s.mu.RLock()
	port := s.httpPort
	s.mu.RUnlock()
	portStr := setupHTTPPort
	if port > 0 {
		portStr = strconv.Itoa(port)
	}
	q := url.Values{}
	if platform == "android" || platform == "ios" {
		q.Set("p", platform)
	}
	if isValidAttemptID(attemptID) {
		q.Set("a", attemptID)
	}
	base := fmt.Sprintf("http://%s/setup", net.JoinHostPort(host, portStr))
	if encoded := q.Encode(); encoded != "" {
		return base + "?" + encoded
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

func isValidAttemptID(id string) bool {
	return validAttemptIDRe.MatchString(id)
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

func (s *mobileSetupServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "mitmproxy-controller",
	})
}

func (s *mobileSetupServer) handleHostSelfCheck(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.isAuthorizedDesktopRequest(r) {
		http.Error(w, "desktop host diagnostics require an authorized localhost session", http.StatusForbidden)
		return
	}

	s.mu.RLock()
	httpPort := s.httpPort
	tlsPort := s.tlsPort
	running := s.running
	s.mu.RUnlock()
	if httpPort <= 0 {
		if parsed, err := strconv.Atoi(setupHTTPPort); err == nil {
			httpPort = parsed
		}
	}

	endp, hasLAN, manual := detectEffectiveLANEndpoint()
	localRespondOK := false
	localRespondDetail := "No active LAN IP to probe"
	if hasLAN && endp.IP != "" && httpPort > 0 {
		probeURL := fmt.Sprintf("http://%s/api/health", net.JoinHostPort(endp.IP, strconv.Itoa(httpPort)))
		client := &http.Client{
			Timeout: 1500 * time.Millisecond,
			Transport: &http.Transport{
				Proxy: nil, // Bypass system proxy so self-check tests direct LAN listener reachability.
			},
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, probeURL, nil)
		if err == nil {
			resp, err := client.Do(req)
			if err != nil {
				localRespondDetail = fmt.Sprintf("Self-probe to %s failed: %v", net.JoinHostPort(endp.IP, strconv.Itoa(httpPort)), err)
			} else {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					localRespondOK = true
					localRespondDetail = fmt.Sprintf("Responding locally on %s", net.JoinHostPort(endp.IP, strconv.Itoa(httpPort)))
				} else {
					localRespondDetail = fmt.Sprintf("Unexpected HTTP %d from %s", resp.StatusCode, net.JoinHostPort(endp.IP, strconv.Itoa(httpPort)))
				}
			}
		}
	}

	fwState, fwDetail := readHostFirewallStatus(r.Context())
	selfOK := hasLAN && running && localRespondOK
	logDiagInfo(
		"mobile",
		"host self-check: ok=%t lan=%s (%s, iface=%s, virtual=%t, manual=%t) setup_port=%d local_probe=%t firewall=%s mitm=%t mitm_lan=%t",
		selfOK, endp.IP, endp.Subnet, endp.Interface, endp.Virtual, manual, httpPort, localRespondOK, fwState, isMitmproxyRunning(), isMitmListeningOnLAN(),
	)

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   selfOK,
		"has_lan":              hasLAN,
		"lan_ip":               endp.IP,
		"lan_cidr":             endp.CIDR,
		"lan_subnet":           endp.Subnet,
		"lan_interface":        endp.Interface,
		"lan_interface_kind":   endp.Kind,
		"lan_virtual":          endp.Virtual,
		"lan_manual":           manual,
		"setup_listening":      running && httpPort > 0,
		"http_port":            httpPort,
		"tls_probe_port":       tlsPort,
		"local_respond_ok":     localRespondOK,
		"local_respond_detail": localRespondDetail,
		"firewall_state":       fwState,
		"firewall_detail":      fwDetail,
		"mitm_running":         isMitmproxyRunning(),
		"mitm_listening_lan":   isMitmListeningOnLAN(),
		"host_os":              runtime.GOOS,
	})
}

func (s *mobileSetupServer) handleHostSelectLAN(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if err := setPreferredLANIP(ip); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	ep, ok, manual := detectEffectiveLANEndpoint()
	msg := "Switched to automatic network selection"
	if manual && ok {
		msg = fmt.Sprintf("Using %s (%s)", ep.IP, ep.Interface)
	} else if ok {
		msg = fmt.Sprintf("Auto-selected %s (%s)", ep.IP, ep.Interface)
	}
	logDiagInfo("mobile", "desktop LAN interface preference updated: %s", msg)
	s.notifyHostChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "lan_ip": ep.IP, "lan_manual": manual})
}

func (s *mobileSetupServer) handleMobilePing(w http.ResponseWriter, r *http.Request) {
	addSecurityHeaders(w, false)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	attemptID := strings.TrimSpace(r.URL.Query().Get("a"))
	detectedOS := detectPlatformFromUserAgent(r.UserAgent())
	sessionPlat := detectedOS
	if sessionPlat == "" {
		qPlat := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("p")))
		if qPlat == "ios" || qPlat == "android" {
			sessionPlat = qPlat
		}
	}
	ip := requestClientIP(r)
	sess, err := s.reg().TouchSetupSessionWithAttempt(sid, ip, sessionPlat, attemptID, time.Now())
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	logDiagOnce(
		"mobile-ping-"+sess.SID,
		"INFO",
		"mobile",
		"phone ping (sid=%s, attempt=%s, platform=%s, detected_os=%s, caller=%s, hairpinned=%t)",
		shortSID(sess.SID), sess.AttemptID, sess.Platform, detectedOS, ip, isHostOwnIP(ip),
	)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"sid":         sess.SID,
		"client_ip":   sess.ClientIP,
		"platform":    sess.Platform,
		"detected_os": detectedOS,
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

func (s *mobileSetupServer) handleIOSOpenSetup(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	deviceID := strings.TrimSpace(r.URL.Query().Get("id"))
	if _, ok := isKnownConnectedPhysicalIOS(deviceID); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "unknown or disconnected physical iOS device"})
		return
	}
	attemptID := strings.TrimSpace(r.URL.Query().Get("attempt"))
	lanIP := detectPrimaryLANIP()
	setupURL := s.MobileURLWithAttempt(lanIP, "ios", attemptID)
	if setupURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "no active LAN IP detected on this computer"})
		return
	}
	msg, err := openSetupURLOnIOSDevice(deviceID, setupURL)
	if err != nil {
		logDiagError("ios", "open setup on iPhone %s failed: %v", deviceID, err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	logDiagInfo("ios", "launched setup URL on iPhone %s (attempt=%s): %s", deviceID, attemptID, msg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "url": setupURL})
}

func (s *mobileSetupServer) handleAndroidOpenSetup(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeLocalMutation(w, r) {
		return
	}
	serial := strings.TrimSpace(r.URL.Query().Get("serial"))
	if !isKnownOnlinePhysicalAndroid(serial) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "unknown or offline physical Android device"})
		return
	}
	attemptID := strings.TrimSpace(r.URL.Query().Get("attempt"))
	lanIP := detectPrimaryLANIP()
	setupURL := s.MobileURLWithAttempt(lanIP, "android", attemptID)
	if setupURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "no active LAN IP detected on this computer"})
		return
	}
	msg, err := openSetupURLOnAndroidDevice(serial, setupURL)
	if err != nil {
		logDiagError("android-physical", "open setup on Android %s failed: %v", serial, err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	logDiagInfo("android-physical", "launched setup URL on Android %s (attempt=%s): %s", serial, attemptID, msg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "url": setupURL})
}

func (s *mobileSetupServer) notifyHostChanged() {
	s.mu.RLock()
	fn := s.onHostStateHook
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// mobileDeviceSummary exposes platform-specific live status ONLY for the owning mobile
// session on /setup (never leaking other devices, UDIDs, or serials).
type mobileDeviceSummary struct {
	Platform              string `json:"platform"`
	DetectedOS            string `json:"detected_os,omitempty"`
	DeviceName            string `json:"device_name,omitempty"`
	OSVersion             string `json:"os_version,omitempty"`
	Transport             string `json:"transport,omitempty"` // "usb", "wifi", ""
	ClientIP              string `json:"client_ip,omitempty"`
	IOSCAProfileChecked   bool   `json:"ios_ca_profile_checked,omitempty"`
	IOSCAProfileInstalled bool   `json:"ios_ca_profile_installed,omitempty"`
	IOSSupportsProfile    bool   `json:"ios_supports_profile,omitempty"`
	AndroidUSBConnected   bool   `json:"android_usb_connected,omitempty"`
	AndroidProxyEnabled   bool   `json:"android_proxy_enabled,omitempty"`
	AndroidProxyValue     string `json:"android_proxy_value,omitempty"`
	AndroidUSBReverse     bool   `json:"android_usb_reverse,omitempty"`
	AndroidStaleUSBProxy  bool   `json:"android_stale_usb_proxy,omitempty"`
	AndroidWiFiState      string `json:"android_wifi_state,omitempty"`
	AndroidWiFiIP         string `json:"android_wifi_ip,omitempty"`
	FlowCount             int    `json:"flow_count,omitempty"`
	HTTPSFlowCount        int    `json:"https_flow_count,omitempty"`
	TrafficState          string `json:"traffic_state,omitempty"`
}

func buildMobileDeviceSummary(snap RegistrySnapshot, sess *SetupSession, ver DeviceVerification, detectedOS string) *mobileDeviceSummary {
	if sess == nil {
		return nil
	}
	plat := normalizeDevicePlatform(ver.Platform)
	if plat == "" {
		plat = normalizeDevicePlatform(sess.Platform)
	}
	if plat == "" {
		plat = detectedOS
	}
	sum := &mobileDeviceSummary{
		Platform:   plat,
		DetectedOS: detectedOS,
		ClientIP:   ver.ClientIP,
	}

	var dev *ManagedDevice
	for i := range snap.Devices {
		cand := &snap.Devices[i]
		if ver.DeviceID != "" && cand.ID == ver.DeviceID {
			dev = cand
			break
		}
		if plat != "" && cand.Platform != plat {
			continue
		}
		if cand.SessionSID == sess.SID || (ver.ClientIP != "" && cand.IP == ver.ClientIP) {
			dev = cand
			break
		}
	}
	if dev == nil {
		return sum
	}
	if sum.ClientIP == "" {
		sum.ClientIP = dev.IP
	}
	// Never disclose USB-discovered iOS hardware metadata (device name, OS version, USB CA profile)
	// to a LAN browser session: iOS does not expose Wi-Fi IP over USB, so single-USB correlation
	// is only a desktop display heuristic and cannot prove that a LAN caller is the plugged-in iPhone.
	// Only expose Android hardware metadata when the phone's verified Wi-Fi IP matches this session's
	// real client IP exactly, preserving wired USB vs wireless ADB transport.
	if dev.Android != nil && dev.Android.WiFiIP != "" && sum.ClientIP != "" && dev.Android.WiFiIP == sum.ClientIP {
		sum.DeviceName = dev.Name
		sum.OSVersion = dev.Android.AndroidVersion
		if dev.Android.Transport == "wifi" {
			sum.Transport = "wifi"
		} else {
			sum.Transport = "usb"
		}
		sum.AndroidUSBConnected = dev.Android.IsWiredUSB()
		sum.AndroidProxyEnabled = dev.Android.ProxyEnabled
		sum.AndroidProxyValue = dev.Android.ProxyValue
		sum.AndroidUSBReverse = dev.Android.USBReverseActive
		sum.AndroidStaleUSBProxy = dev.Android.IsStaleUSBProxy()
		sum.AndroidWiFiState = dev.Android.WiFiState
		sum.AndroidWiFiIP = dev.Android.WiFiIP
	}
	if dev.Traffic != nil {
		sum.FlowCount = dev.Traffic.FlowCount
		sum.HTTPSFlowCount = dev.Traffic.HTTPSFlowCount
		sum.TrafficState = dev.Traffic.State
	}
	return sum
}

type setupStatusResponse struct {
	DesktopAuthorized      bool                          `json:"desktop_authorized"`
	HostOS                 string                        `json:"host_os"`
	MitmRunning            bool                          `json:"mitm_running"`
	WebUIAvailable         bool                          `json:"web_ui_available"`
	TelemetryAvailable     bool                          `json:"telemetry_available"`
	WebUIURL               string                        `json:"web_ui_url,omitempty"`
	AllowLAN               bool                          `json:"allow_lan"`
	MitmListeningLAN       bool                          `json:"mitm_listening_lan"`
	ProfilePinsHost        bool                          `json:"profile_pins_host"`
	LANIP                  string                        `json:"lan_ip"`
	LANCIDR                string                        `json:"lan_cidr,omitempty"`
	LANSubnet              string                        `json:"lan_subnet,omitempty"`
	LANInterface           string                        `json:"lan_interface,omitempty"`
	LANInterfaceKind       string                        `json:"lan_interface_kind,omitempty"`
	LANVirtual             bool                          `json:"lan_virtual,omitempty"`
	LANManual              bool                          `json:"lan_manual,omitempty"`
	LANEndpoints           []LANEndpoint                 `json:"lan_endpoints,omitempty"`
	AttemptID              string                        `json:"attempt_id,omitempty"`
	ProxyPort              string                        `json:"proxy_port"`
	HTTPPort               int                           `json:"http_port"`
	TLSProbePort           int                           `json:"tls_probe_port"`
	TLSProbeReady          bool                          `json:"tls_probe_ready"`
	CertReady              bool                          `json:"cert_ready"`
	CAFingerprint          string                        `json:"ca_fingerprint,omitempty"`
	MobileURLIOS           string                        `json:"mobile_url_ios"`
	MobileURLAndroid       string                        `json:"mobile_url_android"`
	QRIOS                  string                        `json:"qr_ios,omitempty"`
	QRAndroid              string                        `json:"qr_android,omitempty"`
	Verification           DeviceVerification            `json:"verification"`
	MobileDevice           *mobileDeviceSummary          `json:"mobile_device,omitempty"`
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
	reqAttempt := strings.TrimSpace(r.URL.Query().Get("attempt"))
	if !isValidAttemptID(reqAttempt) {
		reqAttempt = ""
	}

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
	lanEndp, hasLAN, lanManual := detectEffectiveLANEndpoint()
	lanIP := ""
	if hasLAN {
		lanIP = lanEndp.IP
	}
	if lanIP != "" {
		logDiagOnce("mobile-lan-ip", "INFO", "mobile", "effective LAN IPv4 detected: %s (iface=%s, subnet=%s, manual=%t)", lanIP, lanEndp.Interface, lanEndp.Subnet, lanManual)
	} else {
		logDiagOnce("mobile-lan-ip", "WARN", "mobile", "no usable LAN IPv4 address detected for mobile setup")
	}

	regSnap := reg.Snapshot(now)

	var ver DeviceVerification
	if isDesktop && sess == nil {
		clearDiagOnce("mobile-desktop-expired")
		ver = regSnap.VerificationForDesktopAttempt(reqPlatform, reqDeviceID, reqAttempt)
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
				"verification state (sid=%s, device=%s, platform=%s, client_ip=%s, setup_reached=%t, setup_live=%t, lan=%t, ca_trusted=%t, proxy=%t, proxy_https=%t, tls_err=%t)",
				shortSID(sess.SID), ver.DeviceID, ver.Platform, ver.ClientIP, ver.SetupPageReached, ver.SetupPageLive, ver.LANOK, ver.CATrusted, ver.ProxyOK, ver.ProxyHTTPSOK, ver.TLSError,
			)
		}
	} else if isLoopbackRequest(r) {
		logDiagOnce("mobile-desktop-expired", "INFO", "mobile", "desktop setup tab polled /api/status without current launch cookie (reopen from tray)")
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
			"device verification (device=%s, platform=%s, client_ip=%s, setup_reached=%t, setup_live=%t, attempt_matched=%t, lan=%t, ca_trusted=%t, proxy=%t, proxy_https=%t, tls_err=%t)",
			ver.DeviceID, ver.Platform, ver.ClientIP, ver.SetupPageReached, ver.SetupPageLive, ver.AttemptMatched, ver.LANOK, ver.CATrusted, ver.ProxyOK, ver.ProxyHTTPSOK, ver.TLSError,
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
		LANCIDR:            lanEndp.CIDR,
		LANSubnet:          lanEndp.Subnet,
		LANInterface:       lanEndp.Interface,
		LANInterfaceKind:   lanEndp.Kind,
		LANVirtual:         lanEndp.Virtual,
		ProxyPort:          proxyPort,
		HTTPPort:           httpPort,
		TLSProbePort:       tlsPort,
		TLSProbeReady:      tlsPort > 0 && caKeyErr == nil,
		CertReady:          certErr == nil,
		CAFingerprint:      fingerprint,
		MobileURLIOS:       s.MobileURLWithAttempt(lanIP, "ios", reqAttempt),
		MobileURLAndroid:   s.MobileURLWithAttempt(lanIP, "android", reqAttempt),
		Verification:       ver,
		MobileDevice:       buildMobileDeviceSummary(regSnap, sess, ver, detectPlatformFromUserAgent(r.UserAgent())),
	}

	// Only expose desktop-privileged metadata (web UI URL with password, QR SVGs, unified device registry)
	// to authenticated localhost desktop sessions — never to LAN or LAN-proxied callers!
	if isDesktop {
		if resp.WebUIAvailable {
			resp.WebUIURL = getWebUIURL()
		}
		resp.LANManual = lanManual
		resp.LANEndpoints = listLANEndpoints()
		resp.AttemptID = reqAttempt
		resp.VerificationByPlatform = map[string]DeviceVerification{
			"ios":     regSnap.VerificationForDesktopAttempt("ios", "", reqAttempt),
			"android": regSnap.VerificationForDesktopAttempt("android", "", reqAttempt),
		}
		resp.Devices = regSnap.Devices
		resp.ActiveClients = regSnap.ActiveClients
		resp.IOSDevices = regSnap.IOSDevices
		resp.AndroidDevices = regSnap.AndroidDevices
		if resp.MobileURLIOS != "" {
			if svg, err := renderQRSVG(resp.MobileURLIOS); err == nil {
				resp.QRIOS = svg
			}
		}
		if resp.MobileURLAndroid != "" {
			if svg, err := renderQRSVG(resp.MobileURLAndroid); err == nil {
				resp.QRAndroid = svg
			}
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

	initialAttempt, _ := newCryptoHexToken(4)
	data := struct {
		InitialPlatform  string
		InitialDeviceID  string
		InitialAttemptID string
		CSRFToken        string
		ProxyPort        string
	}{
		InitialPlatform:  platform,
		InitialDeviceID:  deviceID,
		InitialAttemptID: initialAttempt,
		CSRFToken:        csrf,
		ProxyPort:        proxyPort,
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
	detectedOS := detectPlatformFromUserAgent(r.UserAgent())
	viewPlatform := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("p")))
	if viewPlatform != "ios" && viewPlatform != "android" {
		viewPlatform = detectedOS
	}
	if viewPlatform != "android" {
		viewPlatform = "ios"
	}

	// Register the session under the device's real OS when detectable so scanning the
	// Android QR from an iPhone (or vice versa) never pollutes the wrong platform registry.
	sessionPlat := detectedOS
	if sessionPlat == "" {
		sessionPlat = viewPlatform
	}

	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	attemptID := strings.TrimSpace(r.URL.Query().Get("a"))
	if !isValidAttemptID(attemptID) {
		attemptID = ""
	}
	ip := requestClientIP(r)
	sess, err := s.reg().TouchSetupSessionWithAttempt(sid, ip, sessionPlat, attemptID, time.Now())
	if err != nil {
		http.Error(w, "failed to initialize setup session", http.StatusInternalServerError)
		return
	}
	// Prefer the actual local host interface address this phone reached (via http.LocalAddrContextKey,
	// validated against live host adapters so untrusted Host headers are never reflected).
	localLANIP := resolveRequestLocalLANIP(r)
	hostOnly := localLANIP
	if hostOnly == "" {
		hostOnly = detectPrimaryLANIP()
	}
	s.mu.RLock()
	tlsPort := s.tlsPort
	s.mu.RUnlock()

	if hostOnly == "" {
		hostOnly = proxyHost
	}
	logDiagOnce(
		"mobile-setup-open-"+sess.SID,
		"INFO",
		"mobile",
		"phone opened /setup (sid=%s, attempt=%s, view=%s, session_platform=%s, detected_os=%s, caller=%s, hairpinned=%t, local_ip=%s, server_host=%s)",
		shortSID(sess.SID), attemptID, viewPlatform, sessionPlat, detectedOS, ip, isHostOwnIP(ip), localLANIP, hostOnly,
	)
	fingerprint, _ := getMitmproxyCAFingerprintSHA256()

	data := struct {
		Platform      string
		DetectedOS    string
		SID           string
		AttemptID     string
		ServerHost    string
		ProxyPort     string
		TLSProbePort  string
		CAFingerprint string
	}{
		Platform:      viewPlatform,
		DetectedOS:    detectedOS,
		SID:           sess.SID,
		AttemptID:     attemptID,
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
  .host-label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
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
  .qr-box.empty { background: var(--card2); border: 1px dashed var(--amber); color: #fde68a; text-align: center; padding: 18px; font-size: 13px; line-height: 1.5; height: auto; min-height: 140px; width: 100%; }
  .qr-box svg { width: 100%; height: 100%; display: block; }
  .preflight { padding: 10px 12px; border-radius: 10px; background: #10203a; border: 1px solid rgba(56,189,248,0.45); color: #e0f2fe; font-size: 12.5px; line-height: 1.45; margin-bottom: 12px; }
  .preflight.warn { background: var(--amber-bg); border-color: rgba(245,158,11,0.75); color: #fef3c7; }
  .preflight strong { color: #fff; }
  .preflight-meta { margin-top: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: #93c5fd; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .preflight.warn .preflight-meta { color: #fde68a; }
  .lan-select { background: #0b1222; color: #e2e8f0; border: 1px solid var(--border); border-radius: 7px; padding: 3px 7px; font-size: 11.5px; font-family: inherit; max-width: 100%; cursor: pointer; }
  .usb-hero { padding: 13px; border-radius: 11px; background: #0f2438; border: 1px solid rgba(56,189,248,0.6); margin-bottom: 12px; }
  .usb-hero-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
  .usb-hero-sub { font-size: 12.5px; color: #cbd5e1; margin: 0 0 10px; line-height: 1.45; }
  .usb-hero-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }
  .wait-bar { margin-top: 10px; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12.5px; color: var(--muted); }
  .wait-bar.ok { color: #86efac; font-weight: 600; }
  .link-btn { border: none; background: transparent; color: #7dd3fc; font-weight: 600; font-size: 12.5px; cursor: pointer; padding: 2px 0; text-decoration: underline; text-underline-offset: 2px; }
  .link-btn.emphasized { color: #fde68a; }
  .nudge { margin-top: 8px; padding: 8px 10px; border-radius: 9px; background: rgba(56,189,248,0.1); border: 1px solid rgba(56,189,248,0.35); color: #bae6fd; font-size: 12px; line-height: 1.45; display: none; }
  .trouble { display: none; margin-top: 10px; padding: 12px; border-radius: 10px; background: var(--card2); border: 1px solid var(--border); font-size: 12.5px; line-height: 1.5; color: #cbd5e1; }
  .trouble.open { display: block; }
  .trouble h3 { margin: 0 0 8px; font-size: 13px; color: #fff; }
  .trouble ol { margin: 0 0 10px; padding-left: 18px; }
  .trouble li { margin-bottom: 4px; }
  .selfcheck-res { margin-top: 8px; padding: 8px 10px; border-radius: 8px; background: #0b1222; border: 1px solid var(--border); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; line-height: 1.55; display: none; }
  .tech-details { margin-top: 9px; border-top: 1px solid var(--border); padding-top: 8px; }
  .tech-details summary { cursor: pointer; color: #93c5fd; font-size: 12px; font-weight: 600; }
  .subnet-row { display: flex; gap: 6px; margin-top: 8px; }
  .subnet-input { flex: 1; min-width: 0; background: #0b1222; border: 1px solid var(--border); border-radius: 7px; padding: 6px 9px; color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .subnet-out { margin-top: 6px; font-size: 12px; font-weight: 600; }
  .wifi-fold { margin-top: 8px; }
  .wifi-fold summary { cursor: pointer; color: #93c5fd; font-size: 12.5px; font-weight: 600; padding: 4px 0; }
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

  <div id="usb-proxy-banner" class="stale-banner" style="display:none;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;"></div>

  <div class="grid">
    <div class="card">
      <h2 id="qr-title">1. Connect your iPhone</h2>
      <div id="preflight-box" class="preflight">
        <div id="preflight-msg"><strong>Before scanning:</strong> Turn on <strong>Wi-Fi</strong> and join the same network as this computer.</div>
        <div class="preflight-meta">
          <span id="preflight-meta-text">Detecting network…</span>
          <select id="lan-picker" class="lan-select" style="display:none;" aria-label="Select computer network interface"></select>
        </div>
        <div id="preflight-cta" style="margin-top:8px;display:none;"></div>
      </div>

      <div id="launch-feedback" class="nudge" style="margin:0 0 12px;"></div>

      <div id="android-usb-hero" class="usb-hero" style="display:none;"></div>

      <div id="qr-section">
        <p class="hint" id="qr-hint">Opens setup &amp; CA download over Wi-Fi <strong>before</strong> proxy is configured (no <code>mitm.it</code> catch-22).</p>
        <div id="qr-box" class="qr-box">Loading QR…</div>
        <div id="mobile-url" class="mono-box">Detecting LAN IP…</div>

        <div id="wait-bar" class="wait-bar">
          <span id="wait-status">○ Waiting for your iPhone…</span>
          <div style="display:flex;gap:10px;align-items:center;">
            <button id="new-attempt-btn" class="link-btn" type="button" data-new-attempt="1" style="display:none;">New QR check</button>
            <button id="trouble-toggle" class="link-btn" type="button" data-toggle-trouble="1">Scanned but nothing opened?</button>
          </div>
        </div>
        <div id="wait-nudge" class="nudge">Still waiting — confirm your phone is on <strong>Wi-Fi</strong> (not mobile data) and on the same network as this computer.</div>

        <div id="trouble-panel" class="trouble">
          <h3>Your phone hasn’t reached this computer yet</h3>
          <ol>
            <li><strong>Check Wi-Fi on your phone:</strong> Cellular data (4G/5G) alone cannot reach a local LAN address.</li>
            <li><strong>Check the network:</strong> Avoid Guest Wi-Fi or corporate networks with Client/AP Isolation.</li>
            <li><strong>Check VPN &amp; Firewall:</strong> Pause phone VPN / iCloud Private Relay, and allow incoming connections on your computer’s firewall.</li>
          </ol>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <button id="self-check-btn" class="btn ghost" type="button" data-self-check="1">Check this computer</button>
          </div>
          <div id="self-check-res" class="selfcheck-res"></div>
          <details class="tech-details">
            <summary>Technical details &amp; phone IP subnet check</summary>
            <div id="tech-meta" style="margin-top:6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#cbd5e1;line-height:1.55;"></div>
            <div style="margin-top:8px;font-size:11.5px;color:var(--muted);" id="phone-ip-where">Find IP on iPhone: <strong>Settings → Wi-Fi → ⓘ → IPv4 Address</strong></div>
            <div class="subnet-row">
              <input id="phone-ip-input" class="subnet-input" type="text" placeholder="Enter phone IP (e.g. 192.168.1.30)" autocomplete="off">
              <button class="btn ghost" type="button" data-check-subnet="1" style="padding:6px 10px;font-size:12px;">Check</button>
            </div>
            <div id="subnet-check-out" class="subnet-out"></div>
          </details>
        </div>
      </div>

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
let currentAttemptID = {{.InitialAttemptID}};
let lastStatus = null;
let pollSeq = 0;
let waitingStartedAt = Date.now();
let troubleOpen = false;
let androidWifiExpanded = false;
let lastEndpointSig = '';
let pendingLaunch = null; // { platform, deviceName, attemptID, startedAt, timedOut }
let pendingLaunchTimer = null;

function clearPendingLaunch() {
  if (pendingLaunchTimer) {
    clearTimeout(pendingLaunchTimer);
    pendingLaunchTimer = null;
  }
  pendingLaunch = null;
}

function renderLaunchFeedback() {
  const el = document.getElementById('launch-feedback');
  if (!el) return;
  if (!pendingLaunch || pendingLaunch.platform !== currentPlatform) {
    el.style.display = 'none';
    return;
  }
  el.style.display = 'block';
  if (pendingLaunch.connected) {
    el.style.background = 'var(--green-bg)';
    el.style.borderColor = 'rgba(34,197,94,0.65)';
    el.style.color = '#bbf7d0';
    el.textContent = '✓ Connected! Setup page opened on ' + pendingLaunch.deviceName + '.';
  } else if (pendingLaunch.timedOut) {
    el.style.background = 'var(--amber-bg)';
    el.style.borderColor = 'rgba(245,158,11,0.75)';
    el.style.color = '#fef3c7';
    el.textContent = '⚠ Browser launched on ' + pendingLaunch.deviceName + ', but this computer hasn’t received a connection after 8s — check Settings → Wi-Fi on your phone (not cellular 4G/5G).';
  } else {
    el.style.background = 'rgba(56,189,248,0.12)';
    el.style.borderColor = 'rgba(56,189,248,0.45)';
    el.style.color = '#bae6fd';
    el.textContent = '✓ Browser launch sent to ' + pendingLaunch.deviceName + ' — waiting up to 8s for Wi-Fi connection…';
  }
}

async function launchOnPhone(platform, id, deviceName) {
  selectedDeviceID = platform + ':' + id;
  if (currentPlatform !== platform) {
    setPlatform(platform, true);
  }
  resetAttempt();
  const attempt = currentAttemptID;
  const endpoint = platform === 'ios'
    ? ('/api/ios/open-setup?id=' + encodeURIComponent(id) + '&attempt=' + encodeURIComponent(attempt))
    : ('/api/android/open-setup?serial=' + encodeURIComponent(id) + '&attempt=' + encodeURIComponent(attempt));
  try {
    const res = await fetch(endpoint, { method: 'POST', headers: { 'X-MC-Token': CSRF } });
    const data = await res.json();
    showToast(data.message || (data.ok ? 'Opened on phone' : 'Failed to open on phone'));
    if (!data.ok) return;
    clearPendingLaunch();
    pendingLaunch = { platform: platform, deviceName: deviceName || (platform === 'ios' ? 'iPhone' : 'Android'), attemptID: attempt, startedAt: Date.now(), timedOut: false, connected: false };
    renderLaunchFeedback();
    pendingLaunchTimer = setTimeout(() => {
      if (pendingLaunch && pendingLaunch.attemptID === attempt && !pendingLaunch.connected) {
        pendingLaunch.timedOut = true;
        troubleOpen = true;
        renderLaunchFeedback();
        const tp = document.getElementById('trouble-panel');
        if (tp) tp.classList.add('open');
      }
    }, 8000);
    pollStatus();
  } catch (e) {
    showToast('Failed to open on phone: ' + e);
  }
}

function makeAttemptToken() {
  const arr = new Uint8Array(4);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}

function resetAttempt() {
  clearPendingLaunch();
  renderLaunchFeedback();
  currentAttemptID = makeAttemptToken();
  waitingStartedAt = Date.now();
}

function ipv4ToUint32(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d+$/.test(parts[i])) return null;
    const v = Number(parts[i]);
    if (v < 0 || v > 255) return null;
    n = ((n << 8) | v) >>> 0;
  }
  return n;
}

function isIPInCIDR(ip, cidr) {
  if (!ip || !cidr || cidr.indexOf('/') === -1) return null;
  const parts = String(cidr).trim().split('/');
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(parts[0]);
  const bits = Number(parts[1]);
  if (ipNum === null || netNum === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
  return ((ipNum & mask) >>> 0) === ((netNum & mask) >>> 0);
}

function setPlatform(p, keepDevice) {
  const changed = p !== currentPlatform;
  currentPlatform = (p === 'android') ? 'android' : 'ios';
  if (!keepDevice) {
    selectedDeviceID = '';
  }
  if (changed) {
    waitingStartedAt = Date.now();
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
  const ipWhere = document.getElementById('phone-ip-where');
  if (currentPlatform === 'ios') {
    qrTitle.textContent = '1. Connect your iPhone';
    proxyTitle.textContent = '2. iPhone Setup Checklist';
    proxyHint.textContent = 'Scan QR in Safari to download raw .pem CA cert, verify the SHA-256 fingerprint, trust it once, then set Wi-Fi Manual Proxy.';
    if (ipWhere) ipWhere.innerHTML = 'Find IP on iPhone: <strong>Settings → Wi-Fi → ⓘ → IPv4 Address</strong>';
    steps.innerHTML =
      '<li>Tap <strong>Download CA Cert (.pem)</strong> on iPhone → tap <strong>Allow</strong>.</li>' +
      '<li>Open <strong>Settings → Profile Downloaded → More Details</strong> (verify SHA-256 fingerprint matches left card) → <strong>Install</strong>.</li>' +
      '<li><strong>Crucial:</strong> Open <strong>Settings → General → About → Certificate Trust Settings</strong> → toggle <strong>mitmproxy</strong> ON.</li>' +
      '<li>Open <strong>Settings → Wi-Fi → ⓘ → Configure Proxy → Manual</strong> → enter Server &amp; Port → <strong>Save</strong>.</li>';
    note.innerHTML = '<strong>iOS note:</strong> Apple sandboxes Wi-Fi proxy &amp; Full Trust toggles from CLI tools, so live checks below verify both automatically. Remember to set <em>Configure Proxy → Off</em> when done.<br><strong>LAN security:</strong> Wi-Fi proxy mode lets devices on your local Wi-Fi proxy through this computer (host loopback services &amp; mitmweb are blocked for LAN clients). Turn off on untrusted/public Wi-Fi.';
  } else {
    qrTitle.textContent = '1. Connect your Android';
    proxyTitle.textContent = '2. Android Physical Device Setup';
    proxyHint.textContent = 'Plugged in via USB? Use 1-click USB Proxy & Push CA Cert on the left (works even with Wi-Fi off!). Or use Wi-Fi Manual Proxy.';
    if (ipWhere) ipWhere.innerHTML = 'Find IP on Android: <strong>Settings → Network &amp; internet → Wi-Fi ⚙ → IP address</strong>';
    steps.innerHTML =
      '<li><strong>CA Cert:</strong> Click <strong>Push CA Cert</strong> (USB) or tap <strong>Download CA Cert (.crt)</strong> on phone, verify SHA-256 fingerprint, then install via <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.</li>' +
      '<li><strong>Fastest (USB):</strong> Click <strong>Enable USB Proxy</strong> (<code>adb reverse</code> + <code>http_proxy</code>, no root or Wi-Fi needed). <strong>Important:</strong> disable USB proxy before unplugging or rebooting (or reconnect and click Disable Proxy if internet stops).</li>' +
      '<li><strong>Or Wi-Fi Manual:</strong> <strong>Settings → Network &amp; internet → Wi-Fi ⚙ → Edit ✎ → Advanced → Proxy → Manual</strong> → enter Server &amp; Port → <strong>Save</strong>.</li>';
    note.innerHTML = '<strong>Android 7+ note:</strong> Chrome/browsers and debug builds with <code>network_security_config</code> trust User CAs. Stock release apps ignore User CAs unless rooted (use a Google APIs emulator for system CA injection).<br><strong>LAN security:</strong> When using Wi-Fi proxy mode, host loopback services &amp; mitmweb are blocked for LAN clients; turn off on untrusted/public Wi-Fi.';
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

async function runHostSelfCheck() {
  const btn = document.getElementById('self-check-btn');
  const box = document.getElementById('self-check-res');
  btn.disabled = true;
  btn.textContent = 'Checking…';
  box.style.display = 'block';
  box.textContent = 'Running local host diagnostics…';
  try {
    const res = await fetch('/api/host/self-check', { cache: 'no-store' });
    const d = await res.json();
    const lines = [];
    lines.push((d.has_lan ? '✓' : '✗') + ' LAN IP: ' + (d.lan_cidr || d.lan_ip || 'None detected') + (d.lan_interface ? ' (' + d.lan_interface + ')' : ''));
    if (d.lan_virtual) lines.push('⚠ Selected adapter looks virtual/VPN — check Wi-Fi/Ethernet');
    lines.push((d.setup_listening ? '✓' : '✗') + ' Setup server listener: port ' + (d.http_port || '?'));
    lines.push((d.local_respond_ok ? '✓' : '✗') + ' Local reachability: ' + (d.local_respond_detail || 'Unknown'));
    if (d.firewall_detail) {
      lines.push((d.firewall_state === 'enabled' ? 'ℹ' : '✓') + ' Firewall: ' + d.firewall_detail);
    }
    lines.push((d.mitm_running ? '✓' : '○') + ' mitmproxy: ' + (d.mitm_running ? (d.mitm_listening_lan ? 'Running (Wi-Fi proxy listening)' : 'Running (localhost only)') : 'Stopped'));
    if (d.local_respond_ok) {
      lines.push('ℹ This computer is ready. If phone still times out, check phone Wi-Fi, AP/Guest isolation, phone VPN, or OS firewall.');
    }
    box.textContent = lines.join('\n');
  } catch (e) {
    box.textContent = '✗ Self-check request failed: ' + e;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Check this computer';
  }
}

function runSubnetCompare() {
  const inp = document.getElementById('phone-ip-input');
  const out = document.getElementById('subnet-check-out');
  const phoneIP = (inp.value || '').trim();
  if (!phoneIP) {
    out.textContent = '';
    return;
  }
  if (ipv4ToUint32(phoneIP) === null) {
    out.style.color = '#fde68a';
    out.textContent = '⚠ Enter a valid IPv4 address (for example 192.168.1.30).';
    return;
  }
  const subnet = (lastStatus && lastStatus.lan_subnet) || '';
  if (!subnet) {
    out.style.color = '#fde68a';
    out.textContent = '⚠ Host subnet CIDR unavailable — check computer network connection.';
    return;
  }
  const same = isIPInCIDR(phoneIP, subnet);
  if (same) {
    out.style.color = '#86efac';
    out.textContent = '● Same subnet (' + subnet + '). If QR still fails, check Guest/AP Isolation, phone VPN, or computer Firewall.';
  } else {
    out.style.color = '#fde68a';
    out.textContent = '⚠ Different subnet (' + phoneIP + ' is outside ' + subnet + '). Join the same Wi-Fi network as this computer.';
  }
}

document.addEventListener('click', (ev) => {
  const tab = ev.target.closest('[data-platform]');
  if (tab) { setPlatform(tab.dataset.platform, false); return; }

  const cp = ev.target.closest('[data-copy-id]');
  if (cp) { copyText(cp.dataset.copyId, cp); return; }

  if (ev.target.closest('[data-toggle-trouble]')) {
    troubleOpen = !troubleOpen;
    document.getElementById('trouble-panel').classList.toggle('open', troubleOpen);
    return;
  }

  if (ev.target.closest('[data-toggle-android-qr]')) {
    androidWifiExpanded = !androidWifiExpanded;
    if (lastStatus) renderDynamic(lastStatus);
    return;
  }

  if (ev.target.closest('[data-self-check]')) {
    runHostSelfCheck();
    return;
  }

  if (ev.target.closest('[data-new-attempt]')) {
    resetAttempt();
    pollStatus();
    return;
  }

  if (ev.target.closest('[data-check-subnet]')) {
    runSubnetCompare();
    return;
  }

  const act = ev.target.closest('[data-action]');
  if (act) {
    ev.stopPropagation();
    const kind = act.dataset.action;
    const serial = act.dataset.serial || '';
    if (kind === 'start-mitm') postAction('/api/host/start-mitm');
    else if (kind === 'enable-lan') postAction('/api/host/enable-lan');
    else if (kind === 'ios-open-phone') launchOnPhone('ios', serial, act.dataset.name || 'iPhone');
    else if (kind === 'android-open-phone') launchOnPhone('android', serial, act.dataset.name || serial);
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

document.addEventListener('change', async (ev) => {
  if (ev.target && ev.target.id === 'lan-picker') {
    const val = ev.target.value || '';
    resetAttempt();
    await postAction('/api/host/select-lan?ip=' + encodeURIComponent(val));
  }
});

function renderDynamic(st) {
  const expiredBanner = document.getElementById('session-expired-banner');
  if (st.desktop_authorized === false) {
    expiredBanner.style.display = 'block';
    return;
  }
  expiredBanner.style.display = 'none';

  const hostLabel = st.host_os === 'darwin' ? 'This Mac' : 'This PC';
  const pills = ['<span class="host-label">' + esc(hostLabel) + ' (Host):</span>'];
  if (st.mitm_running) {
    pills.push('<span class="pill ok">✓ mitmproxy Running</span>');
  } else {
    pills.push('<span class="pill warn">✗ mitmproxy Stopped</span><button class="btn" data-action="start-mitm">Start mitmproxy</button>');
  }
  if (st.mitm_listening_lan) {
    pills.push('<span class="pill ok">✓ Host Listening on LAN (' + esc(st.lan_ip || '0.0.0.0') + ':' + esc(st.proxy_port) + ')</span>');
  } else if (st.profile_pins_host) {
    pills.push('<span class="pill warn">⚠ Active profile pins listen_host/mode</span>');
  } else {
    pills.push('<span class="pill warn">✗ Host Localhost-Only (127.0.0.1)</span><button class="btn" data-action="enable-lan">Allow LAN Proxy</button>');
  }
  pills.push(st.cert_ready ? '<span class="pill ok">✓ Host CA Ready</span>' : '<span class="pill warn">✗ Host CA Missing (start mitmproxy)</span>');
  if (st.mitm_running && !st.telemetry_available) {
    pills.push('<span class="pill warn">ℹ Headless mitmdump / custom web UI — live traffic auto-detect unavailable</span>');
  }
  document.getElementById('host-pills').innerHTML = pills.join('');

  document.getElementById('devices-hint').innerHTML = st.host_os === 'darwin'
    ? 'Direct USB status (macOS <code>devicectl</code> for iPhone, <code>adb</code> for Android) combined with live <code>mitmweb</code> telemetry.'
    : 'Direct USB status (<code>adb</code> for Android) combined with live <code>mitmweb</code> telemetry (iPhone connects over Wi-Fi QR).';

  const kindLabel = st.lan_interface_kind === 'wifi' ? 'Wi-Fi' : (st.lan_interface_kind === 'ethernet' ? 'Ethernet' : (st.lan_interface_kind === 'vpn' ? 'VPN' : 'Network'));
  const allDevs = st.devices || [];
  const iosDevs = allDevs.filter(d => d.platform === 'ios');
  const androidDevs = allDevs.filter(d => d.platform === 'android');
  const otherDevs = allDevs.filter(d => d.platform !== 'ios' && d.platform !== 'android');

  const v = st.verification || {};
  const platLabel = currentPlatform === 'android' ? 'Android' : 'iPhone';

  const androidWiFiBadge = (d) => {
    if (!d || d.state !== 'device') return '';
    if (d.wifi_state === 'disabled') return '<span class="pill warn">⚠ Wi-Fi off</span>';
    if (d.wifi_ip) {
      if (st.lan_subnet) {
        const same = isIPInCIDR(d.wifi_ip, st.lan_subnet);
        if (same === true) return '<span class="pill ok">● Same subnet</span>';
        if (same === false) return '<span class="pill warn">⚠ Different subnet (' + esc(d.wifi_ip) + ')</span>';
      }
      return '<span class="pill info">Wi-Fi: ' + esc(d.wifi_ip) + '</span>';
    }
    if (d.wifi_state === 'disconnected') return '<span class="pill warn">○ Wi-Fi disconnected</span>';
    return '<span class="pill">○ Wi-Fi address unavailable</span>';
  };

  const usbBanner = document.getElementById('usb-proxy-banner');
  const activeUSBAndroid = androidDevs.find(dev => {
    const d = dev.android;
    if (!d || d.state !== 'device') return false;
    const usbTarget = '127.0.0.1:' + st.proxy_port;
    return d.proxy_enabled && d.proxy_value === usbTarget;
  });
  if (activeUSBAndroid) {
    const d = activeUSBAndroid.android;
    const devLabel = activeUSBAndroid.name || d.serial;
    const isStale = !d.usb_reverse_active;
    usbBanner.style.display = 'flex';
    if (isStale) {
      usbBanner.innerHTML =
        '<span>⚠ <strong>Stale USB Proxy on ' + esc(devLabel) + '</strong> — tunnel lost; phone has no internet until disabled or re-enabled.</span>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap;"><button class="btn" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button><button class="btn ghost" data-action="android-usb" data-serial="' + esc(d.serial) + '">Re-enable USB Proxy</button></div>';
    } else {
      usbBanner.innerHTML =
        '<span>⚡ <strong>Android USB Proxy active on ' + esc(devLabel) + '</strong> — click <strong>Disable Proxy</strong> before unplugging USB (also auto-disables when you stop mitmproxy or quit).</span>' +
        '<button class="btn" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable USB Proxy</button>';
    }
  } else {
    usbBanner.style.display = 'none';
  }

  // Pre-flight Wi-Fi readiness & smart Android USB / Wi-Fi card.
  // Always honor selectedDeviceID first; never silently mutate device [0] when 2+ wired devices exist.
  const preflightBox = document.getElementById('preflight-box');
  const usbHero = document.getElementById('android-usb-hero');
  const qrSection = document.getElementById('qr-section');
  const wiredAndroids = androidDevs.filter(dev => dev.android && dev.android.state === 'device' && dev.android.transport !== 'wifi');
  const wiredIOSs = iosDevs.filter(dev => dev.ios && dev.ios.transport === 'wired');
  const pickPrimaryWired = (list) => {
    if (selectedDeviceID) {
      const exact = list.find(d => d.id === selectedDeviceID);
      if (exact) return exact;
    }
    if (list.length === 1) return list[0];
    return null;
  };
  const wiredAndroid = pickPrimaryWired(wiredAndroids);
  const wiredIOS = pickPrimaryWired(wiredIOSs);
  const multipleWiredAndroids = currentPlatform === 'android' && wiredAndroids.length > 1 && !wiredAndroid;
  const multipleWiredIOSs = currentPlatform === 'ios' && wiredIOSs.length > 1 && !wiredIOS;
  const netSummary = st.lan_ip
    ? (hostLabel + ' · ' + kindLabel + (st.lan_interface ? ' (' + st.lan_interface + ')' : '') + ' · ' + (st.lan_cidr || st.lan_ip))
    : (hostLabel + ' · No active Wi-Fi/LAN IP');

  if (multipleWiredAndroids) {
    usbHero.innerHTML =
      '<div class="usb-hero-head"><strong>🤖 ' + wiredAndroids.length + ' Android USB devices connected</strong><span class="pill info">Select one below</span></div>' +
      '<p class="usb-hero-sub" style="margin:0;">Click a specific Android device in the <strong>Device Registry</strong> below to target its USB proxy, CA push, or browser launch controls.</p>';
    usbHero.style.display = 'block';
    preflightBox.style.display = 'block';
    qrSection.style.display = 'block';
  } else if (currentPlatform === 'android' && wiredAndroid) {
    const d = wiredAndroid.android;
    const usbTarget = '127.0.0.1:' + st.proxy_port;
    const usbOn = d.proxy_enabled && d.usb_reverse_active && d.proxy_value === usbTarget;
    const usbStale = d.proxy_enabled && !d.usb_reverse_active && d.proxy_value === usbTarget;
    const onSameSubnet = !!(d.wifi_ip && st.lan_subnet && isIPInCIDR(d.wifi_ip, st.lan_subnet) === true);
    const preferUSBPrimary = !onSameSubnet || usbOn || usbStale;

    let heroBtns = '';
    if (usbStale) {
      heroBtns += '<button class="btn" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button>';
      heroBtns += '<button class="btn ghost" data-action="android-usb" data-serial="' + esc(d.serial) + '">Re-enable USB Proxy</button>';
    } else if (usbOn) {
      heroBtns += '<button class="btn" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable USB Proxy</button>';
    } else if (preferUSBPrimary) {
      heroBtns += '<button class="btn" data-action="android-usb" data-serial="' + esc(d.serial) + '">Enable 1-Click USB Proxy</button>';
      if (d.proxy_enabled || d.usb_reverse_active) {
        heroBtns += '<button class="btn ghost" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button>';
      }
    } else {
      heroBtns += '<button class="btn" data-action="android-cert" data-serial="' + esc(d.serial) + '">Push CA Cert</button>';
      if (st.lan_ip) {
        heroBtns += '<button class="btn ghost" data-action="android-open-phone" data-serial="' + esc(d.serial) + '" data-name="' + esc(wiredAndroid.name || d.serial) + '">Open Setup on Phone</button>';
      }
      heroBtns += '<button class="btn ghost" data-action="android-usb" data-serial="' + esc(d.serial) + '">1-Click USB Proxy</button>';
      if (d.proxy_enabled || d.usb_reverse_active) {
        heroBtns += '<button class="btn ghost" data-action="android-off" data-serial="' + esc(d.serial) + '">Disable Proxy</button>';
      }
    }
    if (preferUSBPrimary || usbOn || usbStale) {
      heroBtns += '<button class="btn ghost" data-action="android-cert" data-serial="' + esc(d.serial) + '">Push CA Cert</button>';
    }

    const usbBadge = usbOn ? '<span class="pill ok">✓ USB proxy active</span>' :
      usbStale ? '<span class="pill warn">⚠ Stale USB proxy</span>' : '<span class="pill info">🔌 USB connected</span>';

    if (preferUSBPrimary) {
      usbHero.innerHTML =
        '<div class="usb-hero-head"><strong>🤖 ' + esc(wiredAndroid.name || d.serial) + '</strong><div style="display:flex;gap:6px;flex-wrap:wrap;">' + usbBadge + androidWiFiBadge(d) + '</div></div>' +
        '<p class="usb-hero-sub"><strong>1-Click USB Setup</strong> — works even when phone Wi-Fi is off or on another network. Auto-disables when you stop mitmproxy or quit; click <strong>Disable Proxy</strong> before unplugging USB.</p>' +
        '<div class="usb-hero-actions">' + heroBtns + '</div>' +
        '<button type="button" class="link-btn" data-toggle-android-qr="1">' + (androidWifiExpanded ? '▾ Hide Wi-Fi QR code' : '▸ Use Wi-Fi / QR instead') + '</button>';
      usbHero.style.display = 'block';
      preflightBox.style.display = androidWifiExpanded ? 'block' : 'none';
      qrSection.style.display = androidWifiExpanded ? 'block' : 'none';
    } else {
      usbHero.innerHTML =
        '<div class="usb-hero-head"><strong>🤖 ' + esc(wiredAndroid.name || d.serial) + '</strong><div style="display:flex;gap:6px;flex-wrap:wrap;">' + usbBadge + androidWiFiBadge(d) + '</div></div>' +
        '<p class="usb-hero-sub"><strong>Safe default (Same Wi-Fi):</strong> Push CA Cert over USB, then set Wi-Fi Manual Proxy (safe if you unplug — never affects 4G/5G). Or use <strong>1-Click USB Proxy</strong> (disable before unplugging; auto-clears on Stop/Quit).</p>' +
        '<div class="usb-hero-actions">' + heroBtns + '</div>';
      usbHero.style.display = 'block';
      preflightBox.style.display = 'block';
      qrSection.style.display = 'block';
    }
  } else {
    usbHero.style.display = 'none';
    preflightBox.style.display = 'block';
    qrSection.style.display = 'block';
  }

  const preflightMsg = document.getElementById('preflight-msg');
  const preflightMetaText = document.getElementById('preflight-meta-text');
  const preflightCTA = document.getElementById('preflight-cta');
  const lanPicker = document.getElementById('lan-picker');

  if (!st.lan_ip) {
    preflightBox.className = 'preflight warn';
    preflightMsg.innerHTML = '<strong>No Wi-Fi / LAN network detected on ' + esc(hostLabel) + '.</strong> Connect this computer to Wi-Fi or Ethernet so your phone can reach the setup page.';
  } else if (st.lan_virtual) {
    preflightBox.className = 'preflight warn';
    preflightMsg.innerHTML = '<strong>Possible VPN/virtual network detected.</strong> Phones on your Wi-Fi may not reach a VPN IP — select your Wi-Fi adapter or check this computer’s Wi-Fi connection.';
  } else if (multipleWiredIOSs) {
    preflightBox.className = 'preflight';
    preflightMsg.innerHTML = '<strong>📱 ' + wiredIOSs.length + ' iPhones connected by USB.</strong> Click a specific iPhone in the <strong>Device Registry</strong> below to launch Safari directly, or scan the QR over Wi-Fi.';
  } else if (currentPlatform === 'ios' && wiredIOS && !v.setup_page_live && !v.proxy_ok) {
    preflightBox.className = 'preflight';
    preflightMsg.innerHTML = '<strong>📱 ' + esc(wiredIOS.name || 'iPhone') + ' is connected by USB.</strong> iOS setup still requires <strong>Wi-Fi</strong> — open <strong>Settings → Wi-Fi</strong> and join this computer’s network.';
  } else if (currentPlatform === 'android') {
    preflightBox.className = 'preflight';
    preflightMsg.innerHTML = '<strong>Before scanning:</strong> Turn on <strong>Wi-Fi</strong> on the same network as this computer — or plug in via USB to set up without Wi-Fi.';
  } else {
    const ethNote = st.lan_interface_kind === 'ethernet' ? ' (connected by Ethernet)' : '';
    preflightBox.className = 'preflight';
    preflightMsg.innerHTML = '<strong>Before scanning:</strong> Turn on <strong>Wi-Fi</strong> on your iPhone (not mobile data) and join the same network as this computer' + ethNote + '.';
  }
  preflightMetaText.textContent = netSummary;

  if (currentPlatform === 'ios' && st.host_os === 'darwin' && wiredIOS && wiredIOS.ios && st.lan_ip) {
    preflightCTA.style.display = 'block';
    preflightCTA.innerHTML = '<button type="button" class="btn" data-action="ios-open-phone" data-serial="' + esc(wiredIOS.ios.identifier) + '" data-name="' + esc(wiredIOS.name || 'iPhone') + '">Open Setup on ' + esc(wiredIOS.name || 'iPhone') + ' (Safari)</button>';
  } else {
    preflightCTA.style.display = 'none';
    preflightCTA.innerHTML = '';
  }

  if (pendingLaunch) {
    const matchedLaunch = allDevs.some(d =>
      d.platform === pendingLaunch.platform &&
      d.verification &&
      d.verification.setup_page_reached &&
      d.verification.attempt_id === pendingLaunch.attemptID
    );
    if (matchedLaunch) {
      pendingLaunch.connected = true;
      pendingLaunch.timedOut = false;
      if (pendingLaunchTimer) {
        clearTimeout(pendingLaunchTimer);
        pendingLaunchTimer = null;
      }
    }
  }
  renderLaunchFeedback();

  // Show multi-interface picker ONLY when 2+ usable host LAN endpoints exist.
  const endpoints = st.lan_endpoints || [];
  if (endpoints.length > 1) {
    const desiredVal = st.lan_manual ? (st.lan_ip || '') : '';
    const sig = endpoints.map(e => e.ip + ':' + e.interface + ':' + (e.recommended ? '1' : '0') + ':' + (e.virtual ? '1' : '0')).join('|') + '|' + desiredVal;
    if (sig !== lastEndpointSig) {
      lastEndpointSig = sig;
      const opts = ['<option value="">Auto (' + esc(endpoints[0].ip) + ' · Recommended)</option>'];
      endpoints.forEach(ep => {
        const k = ep.kind === 'wifi' ? 'Wi-Fi' : (ep.kind === 'ethernet' ? 'Ethernet' : (ep.kind === 'vpn' ? 'VPN' : 'LAN'));
        const tag = ep.recommended ? ' · Recommended' : (ep.virtual ? ' · Advanced' : '');
        opts.push('<option value="' + esc(ep.ip) + '">' + esc(k + ' (' + ep.interface + ') · ' + ep.ip + tag) + '</option>');
      });
      lanPicker.innerHTML = opts.join('');
      lanPicker.value = desiredVal;
    }
    lanPicker.style.display = 'inline-block';
  } else {
    lanPicker.style.display = 'none';
    lastEndpointSig = '';
  }

  const qr = (currentPlatform === 'android') ? st.qr_android : st.qr_ios;
  const murl = (currentPlatform === 'android') ? st.mobile_url_android : st.mobile_url_ios;
  const qrBox = document.getElementById('qr-box');
  if (qr && st.lan_ip) {
    qrBox.className = 'qr-box';
    qrBox.innerHTML = qr;
  } else {
    qrBox.className = 'qr-box empty';
    qrBox.innerHTML = '<div><strong>QR hidden — no usable LAN IP</strong><br>Connect ' + esc(hostLabel) + ' to Wi-Fi or Ethernet to generate a scannable QR code.</div>';
  }
  document.getElementById('mobile-url').textContent = murl || 'Unavailable (no active LAN IP)';
  document.getElementById('lan-ip').textContent = st.lan_ip || 'No LAN IP';
  document.getElementById('ca-fp').textContent = st.ca_fingerprint || 'Start mitmproxy first to generate CA cert';

  const formatAgeSec = (sec) => {
    if (!sec || sec < 5) return 'just now';
    if (sec < 60) return sec + 's ago';
    const m = Math.floor(sec / 60);
    return m + 'm ago';
  };

  // Waiting bar & progressive troubleshooting disclosure right below the QR.
  const waitBar = document.getElementById('wait-bar');
  const waitStatus = document.getElementById('wait-status');
  const newAttemptBtn = document.getElementById('new-attempt-btn');
  const troubleBtn = document.getElementById('trouble-toggle');
  const waitNudge = document.getElementById('wait-nudge');
  const troublePanel = document.getElementById('trouble-panel');
  const reachedThisAttemptLive = !!(v.attempt_matched && v.setup_page_live);
  const reachedLive = !!v.setup_page_live;
  if (reachedThisAttemptLive) {
    waitBar.className = 'wait-bar ok';
    waitStatus.textContent = '✓ Connected on Wi-Fi (this QR' + (v.client_ip ? ' · ' + v.client_ip : '') + ')';
    newAttemptBtn.style.display = 'inline';
    troubleBtn.style.display = 'none';
    waitNudge.style.display = 'none';
    troubleOpen = false;
    troublePanel.classList.remove('open');
  } else if (reachedLive) {
    waitBar.className = 'wait-bar ok';
    waitStatus.textContent = '✓ Connected on Wi-Fi (live' + (v.client_ip ? ' · ' + v.client_ip : '') + ')';
    newAttemptBtn.style.display = 'inline';
    troubleBtn.style.display = 'none';
    waitNudge.style.display = 'none';
    troublePanel.classList.remove('open');
  } else if (v.setup_page_reached) {
    waitBar.className = 'wait-bar';
    waitStatus.textContent = '○ Last seen ' + formatAgeSec(v.setup_seen_age_sec) + (v.client_ip ? ' (' + v.client_ip + ')' : '') + ' — not currently pinging';
    newAttemptBtn.style.display = 'none';
    troubleBtn.style.display = 'inline';
    troubleBtn.classList.remove('emphasized');
    waitNudge.style.display = 'none';
    troublePanel.classList.toggle('open', troubleOpen);
  } else {
    waitBar.className = 'wait-bar';
    waitStatus.textContent = '○ Waiting for your ' + platLabel + '…';
    newAttemptBtn.style.display = 'none';
    troubleBtn.style.display = 'inline';
    const elapsedSec = (Date.now() - waitingStartedAt) / 1000;
    troubleBtn.classList.toggle('emphasized', elapsedSec >= 12);
    waitNudge.style.display = (!troubleOpen && elapsedSec >= 25 && st.lan_ip) ? 'block' : 'none';
    troublePanel.classList.toggle('open', troubleOpen);
  }

  const techMeta = document.getElementById('tech-meta');
  if (techMeta) {
    const setupAddr = st.lan_ip ? (st.lan_ip + ':' + (st.http_port || 8897)) : 'Unavailable';
    const phoneReqTxt = v.setup_page_live
      ? ('✓ Live ping' + (v.client_ip ? ' from ' + esc(v.client_ip) : ''))
      : (v.setup_page_reached
        ? ('Last seen ' + esc(formatAgeSec(v.setup_seen_age_sec)) + (v.client_ip ? ' from ' + esc(v.client_ip) : '') + ' (currently idle/offline)')
        : 'None received yet');
    techMeta.innerHTML =
      'Computer: ' + esc(st.lan_ip || 'None') + '<br>' +
      'Subnet: ' + esc(st.lan_subnet || 'Unknown') + '<br>' +
      'Setup server: ' + esc(setupAddr) + '<br>' +
      'Phone request: ' + phoneReqTxt;
  }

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
  } else if (v.setup_page_live) {
    setVRow('v-lan', 'ok', '✓', '1. ' + platLabel + ' Connected on Wi-Fi', v.client_ip ? ('Live setup session from ' + v.client_ip) : 'Live connection to host setup server');
  } else if (v.setup_page_reached) {
    setVRow('v-lan', 'active', '1', '1. ' + platLabel + ' Last Seen ' + formatAgeSec(v.setup_seen_age_sec) + ' (Not Pinging Now)', (v.client_ip ? ('Last reached from ' + v.client_ip + ' — ') : '') + 'phone tab closed or Wi-Fi off; reopen Setup tab on Wi-Fi to re-check');
  } else if (v.lan_ok) {
    setVRow('v-lan', 'ok', '✓', '1. ' + platLabel + ' Connected', currentPlatform === 'android' ? 'USB proxy configured or traffic observed' : (v.client_ip ? ('Traffic observed from ' + v.client_ip) : 'Reached host via proxy'));
  } else {
    setVRow('v-lan', 'active', '1', '1. Waiting for ' + platLabel + ' to Connect…', currentPlatform === 'android' ? 'Use 1-click USB proxy on the left or scan the QR over Wi-Fi' : 'Join the same Wi-Fi on your iPhone, then scan the QR code on the left');
  }
  if (v.ca_trusted) {
    setVRow('v-ca', 'ok', '✓', '2. CA Certificate Trusted', v.setup_page_live || v.proxy_ok ? 'Verified live via HTTPS probe / decrypted TLS' : 'Previously verified via HTTPS probe (recent session)');
  } else if (v.tls_error) {
    setVRow('v-ca', 'warn', '!', '2. CA Untrusted — Enable Trust on ' + platLabel, currentPlatform === 'ios' ? 'Settings → General → About → Certificate Trust Settings → mitmproxy ON' : 'Settings → Security → Install CA certificate (User CA)');
  } else {
    setVRow('v-ca', v.lan_ok ? 'active' : '', '2', '2. CA Certificate Trust', 'Download, verify fingerprint & trust mitmproxy CA on the ' + platLabel);
  }
  if (!st.telemetry_available && st.mitm_running) {
    setVRow('v-proxy', '', 'ℹ', '3. Live Traffic Auto-Detect Unavailable', 'Running mitmdump or non-default mitmweb config; verify traffic directly in mitmproxy logs');
  } else if (v.proxy_ok && !v.tls_error) {
    setVRow('v-proxy', 'ok', '✓', v.proxy_https_ok ? '3. Phone Proxy Verified (HTTPS ✓)' : '3. Phone Proxy Verified', 'Active flows observed in mitmweb' + (v.client_ip ? ' from ' + v.client_ip : ''));
  } else if (v.tls_error) {
    setVRow('v-proxy', 'warn', '!', '3. Phone Proxy Active — HTTPS Blocked by Untrusted CA', v.tls_error_detail || 'TLS handshake failed; complete Step 2 trust toggle');
  } else {
    setVRow('v-proxy', v.ca_trusted ? 'active' : '', '3', '3. Phone Proxy Not Active Yet', 'Not detected yet — configure Manual Proxy on ' + platLabel + ' to ' + (st.lan_ip || '<LAN IP>') + ':' + st.proxy_port + ' (and confirm phone Wi-Fi is ON)');
  }

  const webWrap = document.getElementById('open-web-wrap');
  if (st.web_ui_available && st.web_ui_url) {
    document.getElementById('open-web-link').href = st.web_ui_url;
    webWrap.style.display = 'block';
  } else {
    webWrap.style.display = 'none';
  }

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
      meta.push(d.transport === 'wired' ? 'USB' : 'Local Network');
      if (!dv.setup_page_reached && !dev.traffic) {
        actions += d.transport === 'wired'
          ? '<span class="pill">🔌 USB connected · Wi-Fi unknown</span>'
          : '<span class="pill info">📶 Detected on local network</span>';
      }
      if (d.ca_profile_checked) {
        actions += d.ca_profile_installed ? '<span class="pill ok">CA Profile ✓</span>' : '<span class="pill warn">CA Profile ✗</span>';
      } else if (!d.supports_profile_query) {
        actions += '<span class="pill">CA Profile: USB or QR</span>';
      } else {
        actions += '<span class="pill">CA Profile: Checking…</span>';
      }
      if (st.host_os === 'darwin' && st.lan_ip && d.connected) {
        actions += '<button class="btn ghost" data-action="ios-open-phone" data-serial="' + esc(d.identifier) + '" data-name="' + esc(dev.name || 'iPhone') + '">Open Setup</button>';
      }
    } else if (dev.android) {
      const d = dev.android;
      const online = d.state === 'device';
      const usbTarget = '127.0.0.1:' + st.proxy_port;
      const usbOn = d.proxy_enabled && d.usb_reverse_active && d.proxy_value === usbTarget;
      const usbStale = online && d.proxy_enabled && !d.usb_reverse_active && d.proxy_value === usbTarget;
      meta.push('Android ' + esc(d.android_version || ''));
      meta.push(d.transport === 'wifi' ? 'Wireless ADB' : 'USB');
      meta.push(esc(d.serial));
      actions += !online ? '<span class="pill warn">' + esc(d.state) + '</span>' :
        usbOn ? '<span class="pill ok">✓ USB proxy configured</span>' :
        usbStale ? '<span class="pill warn">⚠ Stale USB Proxy (tunnel lost — no internet)</span>' :
        d.proxy_enabled ? '<span class="pill info">Proxy: ' + esc(d.proxy_value) + '</span>' :
        '<span class="pill">Proxy: Off</span>';
      if (online) {
        actions += androidWiFiBadge(d);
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
        if (st.lan_ip) {
          actions += '<button class="btn ghost" data-action="android-open-phone" data-serial="' + esc(d.serial) + '" data-name="' + esc(dev.name || d.serial) + '">Open Setup</button>';
        }
      }
    } else {
      meta.push(esc((dev.platform || 'device').toUpperCase()));
      meta.push('Wi-Fi');
    }

    if (dev.ip) meta.push(esc(dev.ip));
    if (dv.setup_page_live) {
      actions += '<span class="pill ok">✓ Setup connected</span>';
    } else if (dv.setup_page_reached) {
      actions += '<span class="pill">Setup seen ' + esc(formatAgeSec(dv.setup_seen_age_sec)) + '</span>';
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
    if (currentAttemptID) url += '&attempt=' + encodeURIComponent(currentAttemptID);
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
  .diag.info { display: block; background: #172554; border: 1px solid rgba(96,165,250,0.65); color: #dbeafe; }
  .status-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  .status-meta { font-size: 11.5px; color: var(--muted); }
  .slist { display: flex; flex-direction: column; gap: 7px; }
  .srow { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 9px; background: var(--card2); border: 1px solid var(--border); font-size: 12.5px; }
  .srow.ok { background: var(--green-bg); border-color: rgba(34,197,94,0.6); }
  .srow.warn { background: var(--amber-bg); border-color: rgba(245,158,11,0.7); }
  .srow .sk { color: #cbd5e1; font-weight: 600; }
  .srow .sv { font-weight: 700; text-align: right; color: var(--muted); }
  .srow.ok .sv { color: #86efac; }
  .srow.warn .sv { color: #fde68a; }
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

  <div id="conn-lost-box" class="diag warn" style="margin:0 0 13px;display:none;">
    <div style="font-weight:700;margin-bottom:4px;">⚠ Can’t reach your computer (<span id="conn-lost-host">{{.ServerHost}}</span>)</div>
    <div style="margin-bottom:9px;">Reconnect to the original Wi-Fi network (not cellular). If you just changed proxy settings, double-check the server address and port.</div>
    <button type="button" class="btn" style="margin:0;padding:9px 12px;font-size:13.5px;" data-retry-conn="1">Retry Connection</button>
  </div>

  <div id="mismatch-box" class="diag info" style="margin:0 0 13px;"></div>

  <div id="device-status-card" class="card">
    <div class="status-head">
      <h2 id="ds-title" style="margin:0;">Device Status</h2>
      <span id="ds-meta" class="status-meta">Checking…</span>
    </div>
    <div id="ds-rows" class="slist"></div>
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
const ATTEMPT_ID = {{.AttemptID}};
const DETECTED_OS = {{.DetectedOS}};
const SERVER_HOST = {{.ServerHost}};
const TLS_PORT = {{.TLSProbePort}};
let plat = {{.Platform}};
let checkInFlight = false;
let lastCheckAt = 0;
let lastMobileResult = null;
let lastConnectedAt = 0;
let consecutivePingFails = 0;
let setupFullyVerified = false;

function escM(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function isPlatformMismatch() {
  return (DETECTED_OS === 'ios' || DETECTED_OS === 'android') && DETECTED_OS !== plat;
}

function renderMobileStatusView(result) {
  const pLan = document.getElementById('p-lan');
  const pCA = document.getElementById('p-ca');
  const pPrx = document.getElementById('p-proxy');
  const mismatchBox = document.getElementById('mismatch-box');
  const dsTitle = document.getElementById('ds-title');
  const dsMeta = document.getElementById('ds-meta');
  const dsRows = document.getElementById('ds-rows');
  const diag = document.getElementById('diag-box');
  const step1Card = document.getElementById('card-step1');
  const verifyBtn = document.getElementById('verify-btn');

  const isIOS = plat === 'ios';
  const caLabel = isIOS ? 'Full Trust' : 'User CA';
  const proxyLabel = isIOS ? 'Wi-Fi Proxy' : 'Proxy';
  const rowHTML = (k, v, cls) => '<div class="srow ' + (cls || '') + '"><span class="sk">' + escM(k) + '</span><span class="sv">' + escM(v) + '</span></div>';

  if (isPlatformMismatch()) {
    const realLabel = DETECTED_OS === 'ios' ? 'iPhone (iOS)' : 'Android';
    const viewLabel = isIOS ? 'iPhone (iOS)' : 'Android';
    mismatchBox.style.display = 'block';
    mismatchBox.textContent = 'ℹ This browser is ' + realLabel + '. Showing ' + viewLabel + ' setup guide only — open this QR on an ' + viewLabel + ' device to run live ' + viewLabel + ' verification.';

    pLan.className = 'pill'; pLan.textContent = '○ LAN';
    pCA.className = 'pill'; pCA.textContent = '○ ' + caLabel;
    pPrx.className = 'pill'; pPrx.textContent = '○ ' + proxyLabel;
    step1Card.className = 'card';
    verifyBtn.textContent = 'Switch to ' + (DETECTED_OS === 'ios' ? 'iPhone' : 'Android') + ' to Verify';

    dsTitle.textContent = isIOS ? '📱 iPhone Status' : '🤖 Android Status';
    dsMeta.textContent = 'Not this device (' + realLabel + ')';
    if (isIOS) {
      dsRows.innerHTML =
        rowHTML('CA Profile (Settings)', '○ Open on iPhone to check') +
        rowHTML('Full Trust Toggle', '○ Open on iPhone to verify') +
        rowHTML('Wi-Fi Manual Proxy', '○ Open on iPhone to verify');
    } else {
      dsRows.innerHTML =
        rowHTML('Proxy Mode (USB / Wi-Fi)', '○ Open on Android to check') +
        rowHTML('User CA (Browser / Debug)', '○ Open on Android to verify') +
        rowHTML('Traffic Routing', '○ Open on Android to verify');
    }
    diag.className = 'diag info';
    diag.textContent = 'Live checks stay scoped to ' + realLabel + '. Tap ' + (DETECTED_OS === 'ios' ? 'iPhone' : 'Android') + ' above to view this device’s live status.';
    return;
  }

  mismatchBox.style.display = 'none';
  if (!checkInFlight) {
    verifyBtn.textContent = 'Run Live Verification Check';
  }
  if (!result) {
    pLan.className = 'pill'; pLan.textContent = '○ LAN';
    pCA.className = 'pill'; pCA.textContent = '○ ' + caLabel;
    pPrx.className = 'pill'; pPrx.textContent = '○ ' + proxyLabel;
    dsTitle.textContent = isIOS ? '📱 iPhone Status' : '🤖 Android Status';
    dsMeta.textContent = 'Checking…';
    dsRows.innerHTML = isIOS
      ? rowHTML('CA Profile (Settings)', 'Checking…') + rowHTML('Full Trust Toggle', 'Checking…') + rowHTML('Wi-Fi Manual Proxy', 'Checking…')
      : rowHTML('Proxy Mode (USB / Wi-Fi)', 'Checking…') + rowHTML('User CA (Browser / Debug)', 'Checking…') + rowHTML('Traffic Routing', 'Checking…');
    return;
  }

  const st = result.st || {};
  const v = st.verification || {};
  const md = st.mobile_device || {};
  const lanOK = result.lanOK;
  const caOK = result.caTrustedDirect || v.ca_trusted;
  const proxyOK = v.proxy_ok;

  pLan.className = 'pill ' + (lanOK ? 'ok' : 'warn');
  pLan.textContent = lanOK ? '✓ LAN' : '⚠ LAN Fail';

  pCA.className = 'pill ' + (caOK ? 'ok' : (v.tls_error ? 'warn' : ''));
  pCA.textContent = caOK ? ('✓ ' + caLabel) : (v.tls_error ? '⚠ Untrusted' : ('○ ' + caLabel));

  if (st.mitm_running && !st.telemetry_available) {
    pPrx.className = 'pill';
    pPrx.textContent = 'ℹ mitmdump';
  } else {
    pPrx.className = 'pill ' + (proxyOK && !v.tls_error ? 'ok' : (v.tls_error ? 'warn' : ''));
    pPrx.textContent = proxyOK && !v.tls_error ? ('✓ ' + proxyLabel) : (v.tls_error ? '⚠ TLS Fail' : ('○ ' + proxyLabel));
  }

  const metaParts = [];
  if (lanOK) metaParts.push('✓ Connected to computer');
  if (md.device_name) metaParts.push(md.device_name);
  if (md.os_version) metaParts.push((isIOS ? 'iOS ' : 'Android ') + md.os_version);
  if (md.transport === 'usb') metaParts.push('USB');
  else if (md.transport === 'wifi') metaParts.push('Wi-Fi');
  if (md.client_ip || v.client_ip) metaParts.push(md.client_ip || v.client_ip);

  dsTitle.textContent = isIOS ? '📱 iPhone Status' : '🤖 Android Status';
  dsMeta.textContent = metaParts.join(' · ') || (isIOS ? 'iOS Wi-Fi Session' : 'Android Session');

  if (isIOS) {
    let profVal = '○ Tap Download CA Cert (.pem)', profCls = '';
    if (md.ios_ca_profile_checked) {
      profVal = md.ios_ca_profile_installed ? '✓ Installed (verified via USB)' : '✗ Not installed yet';
      profCls = md.ios_ca_profile_installed ? 'ok' : 'warn';
    } else if (caOK) {
      profVal = '✓ Installed & Trusted';
      profCls = 'ok';
    }

    let trustVal = '○ Enable in Certificate Trust Settings', trustCls = '';
    if (caOK) {
      trustVal = '✓ Full Trust ON';
      trustCls = 'ok';
    } else if (v.tls_error) {
      trustVal = '⚠ Off — Toggle mitmproxy ON';
      trustCls = 'warn';
    }

    let prxVal = '○ Manual Wi-Fi Proxy Off', prxCls = '';
    if (proxyOK && !v.tls_error) {
      prxVal = v.proxy_https_ok
        ? ('✓ Routing HTTPS' + (md.flow_count ? ' (' + md.flow_count + ' flows)' : ''))
        : '✓ Routing HTTP';
      prxCls = 'ok';
    } else if (v.tls_error) {
      prxVal = '⚠ Proxy Active — HTTPS Blocked';
      prxCls = 'warn';
    } else if (!st.mitm_running) {
      prxVal = '⚠ Start mitmproxy on computer';
      prxCls = 'warn';
    } else if (!st.telemetry_available) {
      prxVal = 'ℹ Headless mitmdump (check logs)';
    } else if (!st.mitm_listening_lan) {
      prxVal = '⚠ Enable LAN Mode on computer';
      prxCls = 'warn';
    }

    dsRows.innerHTML =
      rowHTML('CA Profile (VPN & Device Mgmt)', profVal, profCls) +
      rowHTML('Full Trust Toggle (About)', trustVal, trustCls) +
      rowHTML('Wi-Fi Manual Proxy', prxVal, prxCls);
  } else {
    let modeVal = '○ Off — Use USB Proxy or Wi-Fi Manual', modeCls = '';
    if (md.android_stale_usb_proxy) {
      modeVal = '⚠ Stale USB Proxy (tunnel lost — disable on PC)';
      modeCls = 'warn';
    } else if (md.android_usb_reverse && md.android_proxy_enabled) {
      modeVal = '✓ USB Reverse (' + (md.android_proxy_value || '127.0.0.1') + ')';
      modeCls = 'ok';
    } else if (md.android_proxy_enabled) {
      modeVal = '✓ Global Proxy (' + (md.android_proxy_value || 'Wi-Fi') + ')';
      modeCls = 'ok';
    } else if (proxyOK) {
      modeVal = '✓ Wi-Fi Manual Proxy';
      modeCls = 'ok';
    } else if (md.android_usb_connected) {
      modeVal = '○ USB Connected — Click Enable USB Proxy on PC';
    }

    let caVal = '○ Install .crt via Security Settings', caCls = '';
    if (caOK) {
      caVal = '✓ User CA Trusted (Browsers & Debug)';
      caCls = 'ok';
    } else if (v.tls_error) {
      caVal = '⚠ User CA Untrusted';
      caCls = 'warn';
    }

    let trVal = '○ Not routing yet', trCls = '';
    if (proxyOK && !v.tls_error) {
      trVal = v.proxy_https_ok
        ? ('✓ Routing HTTPS' + (md.flow_count ? ' (' + md.flow_count + ' flows)' : ''))
        : '✓ Routing HTTP';
      trCls = 'ok';
    } else if (v.tls_error) {
      trVal = '⚠ Proxy Active — HTTPS Blocked';
      trCls = 'warn';
    } else if (!st.mitm_running) {
      trVal = '⚠ Start mitmproxy on computer';
      trCls = 'warn';
    } else if (!st.telemetry_available) {
      trVal = 'ℹ Headless mitmdump (check logs)';
    } else if (!st.mitm_listening_lan && !md.android_usb_reverse) {
      trVal = '⚠ Enable LAN Mode or USB Proxy on PC';
      trCls = 'warn';
    }

    dsRows.innerHTML =
      rowHTML('Proxy Mode (USB ADB / Wi-Fi)', modeVal, modeCls) +
      rowHTML('User CA Cert (Android 7+)', caVal, caCls) +
      rowHTML('Traffic Routing', trVal, trCls);
  }

  step1Card.className = 'card' + (caOK ? ' ok' : '');
  if (caOK && proxyOK && !v.tls_error) {
    diag.className = 'diag ok';
    diag.textContent = isIOS
      ? '✓ iPhone checks passed! Force-restart target apps on your iPhone to capture HTTPS traffic in mitmweb.'
      : '✓ Android checks passed! Chrome & debug builds with network_security_config will now capture HTTPS traffic in mitmweb.';
  } else if (v.tls_error || (proxyOK && !caOK)) {
    diag.className = 'diag warn';
    diag.textContent = isIOS
      ? '⚠ Proxy is routing, but HTTPS CA is not trusted yet. Go to Settings → General → About → Certificate Trust Settings and toggle mitmproxy ON.'
      : '⚠ Proxy is routing, but User CA certificate is not trusted yet. Install mitmproxy-ca-cert.crt via Settings → Security → Install a certificate → CA certificate.';
  } else if (!st.mitm_running) {
    diag.className = 'diag warn';
    diag.textContent = '⚠ Host mitmproxy is stopped. Click Start mitmproxy on your computer.';
  } else if (!st.telemetry_available) {
    diag.className = 'diag warn';
    diag.textContent = (caOK ? '✓ CA is trusted! ' : '') + 'Host is running headless mitmdump or custom web UI, so live proxy auto-detection is unavailable — check captured logs directly.';
  } else if (!st.mitm_listening_lan && isIOS) {
    diag.className = 'diag warn';
    diag.textContent = '⚠ Host LAN mode is off (localhost only). Enable LAN Mode on your computer so your iPhone can reach mitmproxy.';
  } else if (!st.mitm_listening_lan && !isIOS) {
    diag.className = 'diag warn';
    diag.textContent = '⚠ Host LAN mode is off for Wi-Fi proxy. Enable LAN Mode on your computer — or click Enable USB Proxy (adb reverse) if plugged in via USB.';
  } else if (caOK && !proxyOK) {
    diag.className = 'diag warn';
    diag.textContent = '✓ CA is trusted! Now complete Step 2 (Configure Proxy) and tap Run Live Verification Check again.';
  } else {
    diag.className = 'diag warn';
    diag.textContent = 'Complete Step 1 (Install & Trust CA) and Step 2 (Configure Proxy), then return here — checks run automatically.';
  }
}

function setPlat(p, fromUser) {
  const nextPlat = (p === 'android') ? 'android' : 'ios';
  const changed = nextPlat !== plat;
  plat = nextPlat;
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
  if (fromUser && !DETECTED_OS && changed) {
    lastMobileResult = null;
  }
  renderMobileStatusView(lastMobileResult);
  if (fromUser && !isPlatformMismatch() && !lastMobileResult) {
    runChecks(false);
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
  if (isPlatformMismatch()) {
    renderMobileStatusView(lastMobileResult);
    return;
  }
  const now = Date.now();
  if (checkInFlight || (!manual && now - lastCheckAt < 1000)) return;
  checkInFlight = true;
  lastCheckAt = now;
  const btn = document.getElementById('verify-btn');
  const connLost = document.getElementById('conn-lost-box');
  btn.textContent = 'Checking…';

  try {
    const nonce = makeFreshNonce();
    const sessionPlat = DETECTED_OS || plat;

    // 1. Verify LAN reachability & adopt canonical SID (handles mid-setup DHCP IP changes)
    let lanOK = false;
    try {
      let pingURL = '/api/ping?sid=' + encodeURIComponent(SID) + '&p=' + encodeURIComponent(sessionPlat);
      if (ATTEMPT_ID) pingURL += '&a=' + encodeURIComponent(ATTEMPT_ID);
      const pr = await fetchWithTimeout(pingURL, { cache: 'no-store' }, 3000);
      if (pr.ok) {
        lanOK = true;
        try {
          const pingData = await pr.json();
          if (pingData && pingData.sid) SID = pingData.sid;
        } catch (e) {}
      }
    } catch (e) {}

    // Short-circuit immediately when host is unreachable instead of wasting 5s on TLS/proxy probes.
    if (!lanOK) {
      consecutivePingFails++;
      const pLan = document.getElementById('p-lan');
      pLan.className = 'pill warn';
      pLan.textContent = '⚠ Disconnected';
      if (manual || consecutivePingFails >= 2) {
        connLost.style.display = 'block';
      }
      if (lastConnectedAt > 0) {
        const ago = Math.max(1, Math.round((Date.now() - lastConnectedAt) / 1000));
        document.getElementById('ds-meta').textContent = '⚠ Disconnected · last checked ' + ago + 's ago';
      }
      const diag = document.getElementById('diag-box');
      diag.className = 'diag warn';
      diag.textContent = 'Can’t reach ' + SERVER_HOST + '. Check Wi-Fi is ON (same network as your computer), or verify the manual proxy server/port if you just edited proxy settings.';
      return;
    }

    consecutivePingFails = 0;
    lastConnectedAt = Date.now();
    connLost.style.display = 'none';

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
    const vv = st.verification || {};
    setupFullyVerified = !!( (caTrustedDirect || vv.ca_trusted) && vv.proxy_ok && !vv.tls_error );
    lastMobileResult = { lanOK: lanOK, caTrustedDirect: caTrustedDirect, st: st };
    renderMobileStatusView(lastMobileResult);
  } catch (e) {
    consecutivePingFails++;
    if (manual || consecutivePingFails >= 2) {
      connLost.style.display = 'block';
    }
    const diag = document.getElementById('diag-box');
    diag.className = 'diag warn';
    diag.textContent = 'Unable to reach host setup server (' + SERVER_HOST + ') — confirm same Wi-Fi, proxy IP/port, and computer firewall.';
  } finally {
    checkInFlight = false;
    if (isPlatformMismatch()) {
      btn.textContent = 'Switch to ' + (DETECTED_OS === 'ios' ? 'iPhone' : 'Android') + ' to Verify';
    } else {
      btn.textContent = 'Run Live Verification Check';
    }
  }
}

async function backgroundPingCheck() {
  if (document.hidden || checkInFlight || isPlatformMismatch()) return;
  const sessionPlat = DETECTED_OS || plat;
  try {
    let pingURL = '/api/ping?sid=' + encodeURIComponent(SID) + '&p=' + encodeURIComponent(sessionPlat);
    if (ATTEMPT_ID) pingURL += '&a=' + encodeURIComponent(ATTEMPT_ID);
    const pr = await fetchWithTimeout(pingURL, { cache: 'no-store' }, 2500);
    if (pr.ok) {
      let sidChanged = false;
      try {
        const pingData = await pr.json();
        if (pingData && pingData.sid && pingData.sid !== SID) {
          SID = pingData.sid;
          sidChanged = true;
        }
      } catch (e) {}
      const wasDown = consecutivePingFails > 0;
      consecutivePingFails = 0;
      lastConnectedAt = Date.now();
      document.getElementById('conn-lost-box').style.display = 'none';
      if (wasDown || sidChanged) runChecks(false);
      return;
    }
  } catch (e) {}
  consecutivePingFails++;
  if (consecutivePingFails >= 2) {
    const pLan = document.getElementById('p-lan');
    pLan.className = 'pill warn';
    pLan.textContent = '⚠ Disconnected';
    if (lastConnectedAt > 0) {
      const ago = Math.max(1, Math.round((Date.now() - lastConnectedAt) / 1000));
      document.getElementById('ds-meta').textContent = '⚠ Disconnected · last checked ' + ago + 's ago';
    }
    document.getElementById('conn-lost-box').style.display = 'block';
  }
}

document.addEventListener('click', (ev) => {
  const tab = ev.target.closest('[data-plat]');
  if (tab) { setPlat(tab.dataset.plat, true); return; }
  const cp = ev.target.closest('[data-copy]');
  if (cp) { copyField(cp.dataset.copy, cp); return; }
  if (ev.target.closest('[data-retry-conn]')) {
    runChecks(true);
    return;
  }
  if (ev.target.closest('[data-verify]')) {
    if (isPlatformMismatch()) {
      setPlat(DETECTED_OS, true);
      runChecks(true);
    } else {
      runChecks(true);
    }
  }
});

setPlat(plat, false);
runChecks(false);
setInterval(backgroundPingCheck, 6000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) runChecks(false); });
window.addEventListener('focus', () => runChecks(false));
window.addEventListener('online', () => runChecks(false));
</script>
</body>
</html>`))
