package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	proxyHost          = "127.0.0.1"
	proxyLANHost       = "0.0.0.0"
	proxyPort          = "8899"
	webUIPort          = "8898"
	setupHTTPPort      = "8897"
	setupTLSProbePort  = "8896"
	maxLogFiles        = 10
	mitmStartupWait    = 400 * time.Millisecond
	mitmStderrTailSize = 8192
)

type mitmWebConfig struct {
	Host     string
	Port     string
	Password string
}

func effectiveWebConfigForProfile(profile ServiceProfile) mitmWebConfig {
	host := profileOptionOrDefault(profile.SetOptions, "web_host", proxyHost)
	if host == "" {
		host = proxyHost
	}
	port := profileOptionOrDefault(profile.SetOptions, "web_port", webUIPort)
	if port == "" {
		port = webUIPort
	}
	pass := profileOptionOrDefault(profile.SetOptions, "web_password", getMitmWebPassword())
	return mitmWebConfig{Host: host, Port: port, Password: pass}
}

func (cfg mitmWebConfig) browserHost() string {
	h := strings.TrimSpace(strings.Trim(cfg.Host, "[]"))
	switch h {
	case "", "0.0.0.0", "::":
		return proxyHost
	default:
		return h
	}
}

func (cfg mitmWebConfig) baseURL() string {
	host := cfg.browserHost()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		port = webUIPort
	}
	return fmt.Sprintf("http://%s:%s", host, port)
}

func (cfg mitmWebConfig) authenticatedURL() string {
	base := cfg.baseURL()
	if cfg.Password == "" {
		return base + "/"
	}
	return fmt.Sprintf("%s/?token=%s", base, url.QueryEscape(cfg.Password))
}

func findMitmBinary(name string) string {
	if path, err := exec.LookPath(name); err == nil {
		return path
	}

	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates,
			filepath.Join("/opt/homebrew/bin", name),
			filepath.Join("/usr/local/bin", name),
			filepath.Join("/Library/Frameworks/Python.framework/Versions/Current/bin", name),
		)
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, ".local", "bin", name))
		}
	case "windows":
		exeName := name
		if !strings.HasSuffix(strings.ToLower(exeName), ".exe") {
			exeName += ".exe"
		}
		for _, envVar := range []string{"LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"} {
			if base := strings.TrimSpace(os.Getenv(envVar)); base != "" {
				if envVar == "LOCALAPPDATA" {
					candidates = append(candidates, filepath.Join(base, "Programs", "mitmproxy", "bin", exeName))
				} else {
					candidates = append(candidates, filepath.Join(base, "mitmproxy", "bin", exeName))
				}
			}
		}
	}

	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

var (
	mitmOpMu         sync.Mutex
	mitmMu           sync.RWMutex
	mitmProcess      *os.Process
	mitmCmd          *exec.Cmd
	currentLogPath   string
	logsDir          string
	usingMitmweb     bool
	activeWebConfig  mitmWebConfig
	mitmListeningLAN bool

	webPasswordOnce sync.Once
	runtimeWebPass  string
)

// getMitmWebPassword returns a high-entropy random password generated once per
// controller launch so mitmweb is never protected by a static hardcoded secret.
func getMitmWebPassword() string {
	webPasswordOnce.Do(func() {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err == nil {
			runtimeWebPass = hex.EncodeToString(buf)
			return
		}
		// Fallback only if crypto/rand is unavailable.
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())))
		runtimeWebPass = hex.EncodeToString(sum[:24])
	})
	return runtimeWebPass
}

// cappedTailBuffer is a concurrency-safe io.Writer that retains only the most recent
// maxBytes written so long-running mitmproxy processes never accumulate unbounded memory.
type cappedTailBuffer struct {
	mu       sync.Mutex
	maxBytes int
	buf      []byte
}

func newCappedTailBuffer(maxBytes int) *cappedTailBuffer {
	if maxBytes <= 0 {
		maxBytes = mitmStderrTailSize
	}
	return &cappedTailBuffer{maxBytes: maxBytes}
}

func (b *cappedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= b.maxBytes {
		b.buf = append(b.buf[:0], p[len(p)-b.maxBytes:]...)
		return len(p), nil
	}
	total := len(b.buf) + len(p)
	if total > b.maxBytes {
		drop := total - b.maxBytes
		copy(b.buf, b.buf[drop:])
		b.buf = b.buf[:len(b.buf)-drop]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *cappedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return ""
}

func init() {
	logsDir = getLogsDir()
}

func getLogsDir() string {
	configDir, err := os.UserConfigDir()
	if err != nil {
		configDir = os.TempDir()
	}
	return filepath.Join(configDir, "mitmproxy-controller", "logs")
}

func ensureLogsDir() error {
	return os.MkdirAll(logsDir, 0755)
}

func generateLogFilename() string {
	timestamp := time.Now().Format("20060102-150405")
	return filepath.Join(logsDir, fmt.Sprintf("flows-%s.mitm", timestamp))
}

func cleanupOldLogs() {
	entries, err := os.ReadDir(logsDir)
	if err != nil {
		return
	}

	var logFiles []os.DirEntry
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".mitm" {
			logFiles = append(logFiles, e)
		}
	}

	if len(logFiles) <= maxLogFiles {
		return
	}

	sort.Slice(logFiles, func(i, j int) bool {
		infoI, _ := logFiles[i].Info()
		infoJ, _ := logFiles[j].Info()
		return infoI.ModTime().After(infoJ.ModTime())
	})

	for _, f := range logFiles[maxLogFiles:] {
		os.Remove(filepath.Join(logsDir, f.Name()))
	}
}

func startMitm() string {
	mitmOpMu.Lock()
	defer mitmOpMu.Unlock()
	return startMitmLocked()
}

func startMitmLocked() string {
	if err := loadProfilesFromDisk(); err != nil {
		return fmt.Sprintf("Failed to load profiles: %v", err)
	}
	activeProfile, ok := getSelectedProfile()
	if !ok {
		return "No active profile found"
	}

	mitmMu.Lock()
	if mitmProcess != nil {
		if isProcessAlive(mitmProcess) {
			mitmMu.Unlock()
			return "mitmproxy is already running"
		}
		mitmProcess = nil
		mitmCmd = nil
		usingMitmweb = false
		activeWebConfig = mitmWebConfig{}
		mitmListeningLAN = false
	}
	mitmMu.Unlock()

	if err := ensureLogsDir(); err != nil {
		return fmt.Sprintf("Failed to create logs directory: %v", err)
	}

	cleanupOldLogs()

	logPath := generateLogFilename()

	var (
		cmd    *exec.Cmd
		useWeb bool
		webCfg mitmWebConfig
	)
	if mitmwebBin := findMitmBinary("mitmweb"); mitmwebBin != "" {
		webCfg = effectiveWebConfigForProfile(activeProfile)
		args, buildErr := buildMitmArgs(true, logPath, activeProfile)
		if buildErr != nil {
			return fmt.Sprintf("Failed to build mitmweb command: %v", buildErr)
		}
		cmd = exec.Command(mitmwebBin, args...)
		useWeb = true
	} else if mitmdumpBin := findMitmBinary("mitmdump"); mitmdumpBin != "" {
		logDiagWarn("mitm", "mitmweb binary not found; falling back to headless mitmdump (Web UI unavailable)")
		args, buildErr := buildMitmArgs(false, logPath, activeProfile)
		if buildErr != nil {
			return fmt.Sprintf("Failed to build mitmdump command: %v", buildErr)
		}
		cmd = exec.Command(mitmdumpBin, args...)
		useWeb = false
	} else {
		return "Failed to start mitmproxy: neither mitmweb nor mitmdump found in PATH"
	}

	configureMitmCmd(cmd)
	stderrTail := newCappedTailBuffer(mitmStderrTailSize)
	cmd.Stderr = stderrTail

	if err := cmd.Start(); err != nil {
		return fmt.Sprintf("Failed to start mitmproxy: %v", err)
	}

	listeningLAN := isEffectiveLANListenHost(activeProfile)

	mitmMu.Lock()
	mitmProcess = cmd.Process
	mitmCmd = cmd
	currentLogPath = logPath
	usingMitmweb = useWeb
	if useWeb {
		activeWebConfig = webCfg
	} else {
		activeWebConfig = mitmWebConfig{}
	}
	mitmListeningLAN = listeningLAN
	mitmMu.Unlock()

	appMobileTelemetry.invalidateSession()

	exitCh := make(chan error, 1)
	go func() {
		waitErr := cmd.Wait()
		mitmMu.Lock()
		stillOwned := mitmCmd == cmd
		if stillOwned {
			mitmProcess = nil
			mitmCmd = nil
			usingMitmweb = false
			activeWebConfig = mitmWebConfig{}
			mitmListeningLAN = false
		}
		mitmMu.Unlock()
		exitCh <- waitErr
		if stillOwned && waitErr != nil {
			detail := lastNonEmptyLine(stderrTail.String())
			if detail != "" {
				logDiagWarn("mitm", "mitmproxy exited unexpectedly (%v): %s", waitErr, detail)
			} else {
				logDiagWarn("mitm", "mitmproxy exited unexpectedly: %v", waitErr)
			}
		}
	}()

	mode := "mitmdump"
	if useWeb {
		mode = "mitmweb"
	}

	// Verify the process survives initial option/addon parsing and port binding so
	// fatal startup errors (e.g. OptionsError, port in use) are surfaced immediately.
	select {
	case waitErr := <-exitCh:
		fullErr := stderrTail.String()
		headline := lastNonEmptyLine(fullErr)
		if fullErr != "" {
			logDiagError("mitm", "%s exited immediately during startup (%v): %s", mode, waitErr, fullErr)
		} else {
			logDiagError("mitm", "%s exited immediately during startup: %v", mode, waitErr)
		}
		if headline != "" {
			return fmt.Sprintf("Failed to start %s: %s", mode, headline)
		}
		if waitErr != nil {
			return fmt.Sprintf("Failed to start %s: exited immediately (%v)", mode, waitErr)
		}
		return fmt.Sprintf("Failed to start %s: exited immediately", mode)
	case <-time.After(mitmStartupWait):
	}

	lanSuffix := ""
	if listeningLAN {
		lanSuffix = " | LAN: on"
	}
	return fmt.Sprintf("%s started (PID: %d) | profile: %s%s", mode, cmd.Process.Pid, activeProfile.Name, lanSuffix)
}

func stopMitm() string {
	mitmOpMu.Lock()
	defer mitmOpMu.Unlock()
	return stopMitmLocked(true)
}

func stopMitmLocked(allowKillExternal bool) string {
	mitmMu.RLock()
	proc := mitmProcess
	mitmMu.RUnlock()
	if proc != nil {
		if err := terminateProcessGracefully(proc, 2*time.Second); err != nil {
			return fmt.Sprintf("Failed to stop mitmproxy: %v", err)
		}
		mitmMu.Lock()
		mitmProcess = nil
		mitmCmd = nil
		usingMitmweb = false
		activeWebConfig = mitmWebConfig{}
		mitmListeningLAN = false
		mitmMu.Unlock()
		appMobileTelemetry.clear()
		return "mitmproxy stopped"
	}

	if allowKillExternal && killExistingMitmproxy() {
		mitmMu.Lock()
		usingMitmweb = false
		activeWebConfig = mitmWebConfig{}
		mitmListeningLAN = false
		mitmMu.Unlock()
		appMobileTelemetry.clear()
		return "mitmproxy stopped"
	}

	return "No mitmproxy process found"
}

func hasManagedMitmProcess() bool {
	mitmMu.RLock()
	proc := mitmProcess
	mitmMu.RUnlock()
	return proc != nil && isProcessAlive(proc)
}

func isMitmproxyRunning() bool {
	if hasManagedMitmProcess() {
		return true
	}
	return checkExistingMitmproxy()
}

// effectiveProxyListenHostForProfile resolves the single listen_host passed to mitmproxy,
// preventing duplicate `--set listen_host=...` flags (which mitmproxy 12 rejects).
func effectiveProxyListenHostForProfile(profile ServiceProfile) string {
	for k, v := range profile.SetOptions {
		if strings.EqualFold(strings.TrimSpace(k), "listen_host") {
			return strings.TrimSpace(v)
		}
	}
	if isAllowLANEnabled() {
		return proxyLANHost
	}
	return proxyHost
}

func profilePinsListenHost(profile ServiceProfile) bool {
	for k := range profile.SetOptions {
		if strings.EqualFold(strings.TrimSpace(k), "listen_host") {
			return true
		}
	}
	hasOverride, host, _ := parseModeEndpointOverride(profile.Mode)
	return hasOverride && host != ""
}

func isEffectiveLANListenHost(profile ServiceProfile) bool {
	if hasOverride, host, _ := parseModeEndpointOverride(profile.Mode); hasOverride && host != "" {
		return host == proxyLANHost || host == "::"
	}
	h := effectiveProxyListenHostForProfile(profile)
	return h == "" || h == proxyLANHost || h == "::"
}

func isMitmListeningOnLAN() bool {
	if !isMitmproxyRunning() {
		return false
	}
	mitmMu.RLock()
	listening := mitmListeningLAN
	mitmMu.RUnlock()
	return listening
}

func getMitmproxyPublicCertPEMPath() string {
	pemPath := filepath.Join(getMitmHomeDirectory(), "mitmproxy-ca-cert.pem")
	if _, err := os.Stat(pemPath); err == nil {
		return pemPath
	}
	return getMitmproxyCertPath()
}

// readMitmproxyPublicCertPEM reads the public CA cert and guarantees valid PEM output
// (converting DER .cer on Windows if mitmproxy-ca-cert.pem is absent).
func readMitmproxyPublicCertPEM() ([]byte, error) {
	raw, err := os.ReadFile(getMitmproxyPublicCertPEMPath())
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(raw); block != nil && block.Type == "CERTIFICATE" {
		return raw, nil
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid CA certificate format: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil
}

// getMitmproxyCAFingerprintSHA256 returns the colon-separated uppercase SHA-256
// fingerprint of mitmproxy's public CA cert so users can verify authenticity before trusting it.
func getMitmproxyCAFingerprintSHA256() (string, error) {
	pemBytes, err := readMitmproxyPublicCertPEM()
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", fmt.Errorf("invalid CA PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse CA cert: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}

func getMitmproxyCAPEMPath() string {
	return filepath.Join(getMitmHomeDirectory(), "mitmproxy-ca.pem")
}

func getActiveWebConfig() (cfg mitmWebConfig, available bool, isExternal bool) {
	mitmMu.RLock()
	proc := mitmProcess
	web := usingMitmweb
	managedCfg := activeWebConfig
	mitmMu.RUnlock()

	if proc != nil && isProcessAlive(proc) {
		if web {
			return managedCfg, true, false
		}
		return mitmWebConfig{}, false, false
	}

	if extCfg, ok := detectExternalMitmweb(); ok {
		return extCfg, true, true
	}

	if profile, ok := getSelectedProfile(); ok {
		return effectiveWebConfigForProfile(profile), false, false
	}
	return mitmWebConfig{Host: proxyHost, Port: webUIPort, Password: getMitmWebPassword()}, false, false
}

func getWebUIBaseURL() string {
	cfg, _, _ := getActiveWebConfig()
	return cfg.baseURL()
}

func getWebUIURL() string {
	cfg, _, _ := getActiveWebConfig()
	return cfg.authenticatedURL()
}

func isWebUIAvailable() bool {
	_, avail, _ := getActiveWebConfig()
	return avail
}

func getLogsDirectory() string {
	return logsDir
}

func getCurrentLogPath() string {
	mitmMu.RLock()
	p := currentLogPath
	mitmMu.RUnlock()
	return p
}

func getMitmHomeDirectory() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.TempDir()
	}
	return filepath.Join(home, ".mitmproxy")
}

func ensureMitmHomeDirectoryExists() (string, error) {
	mitmHomeDir := getMitmHomeDirectory()
	absPath, err := filepath.Abs(mitmHomeDir)
	if err == nil {
		mitmHomeDir = absPath
	}

	if err := os.MkdirAll(mitmHomeDir, 0755); err != nil {
		return "", err
	}
	return mitmHomeDir, nil
}

func getMitmConfigPath() string {
	return filepath.Join(getMitmHomeDirectory(), "config.yaml")
}

func ensureMitmConfigExists() (string, error) {
	mitmHomeDir, err := ensureMitmHomeDirectoryExists()
	if err != nil {
		return "", err
	}
	configPath := filepath.Join(mitmHomeDir, "config.yaml")

	f, err := os.OpenFile(configPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err == nil {
		if closeErr := f.Close(); closeErr != nil {
			return "", closeErr
		}
		return configPath, nil
	}
	if os.IsExist(err) {
		return configPath, nil
	}

	return "", err
}

// lanLoopbackGuardAddonSource is loaded automatically whenever mitmproxy binds to a LAN
// address (0.0.0.0 / ::) so non-loopback LAN clients cannot proxy into loopback-only host
// services (mitmweb, local dev servers, DB consoles, desktop setup endpoints) directly or
// via DNS rebinding. Local clients (host proxy, iOS Simulator, Android Emulator, USB reverse)
// remain unaffected.
const lanLoopbackGuardAddonSource = `# Managed by mitmproxy-controller. Do not edit manually.
import asyncio
import ipaddress
import socket
from mitmproxy import ctx, http
from mitmproxy.proxy import server_hooks

BLOCK_BODY = b"Blocked by mitmproxy-controller: LAN clients cannot proxy to host loopback or mitmweb."
BLOCK_ERR = "Blocked by mitmproxy-controller: LAN clients cannot proxy to host loopback or mitmweb"


def _parse_ip(raw: str):
    if not raw:
        return None
    s = raw.strip().strip("[]").split("%", 1)[0]
    if not s:
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        # Handle BSD IPv4 shorthands like 127.1, 0177.0.0.1, 0x7f000001, 2130706433.
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(s))
        except OSError:
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_loopback_or_unspecified_ip(ip) -> bool:
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def _client_is_non_loopback(peername) -> bool:
    if not peername:
        return False
    ip = _parse_ip(str(peername[0]))
    if ip is None:
        return True
    return not ip.is_loopback


def _is_blocked_literal_destination(host: str, port) -> bool:
    h = (host or "").strip().strip("[]").rstrip(".").lower()
    if h in ("localhost", "ip6-localhost", "ip6-loopback") or h.endswith(".localhost"):
        return True
    ip = _parse_ip(h)
    if _is_loopback_or_unspecified_ip(ip):
        return True
    web_port = getattr(ctx.options, "web_port", 8898)
    if port is not None and web_port and int(port) == int(web_port):
        web_host = str(getattr(ctx.options, "web_host", "127.0.0.1") or "").strip().lower()
        if h == web_host or h == "":
            return True
    return False


class _LANLoopbackGuard:
    def http_connect(self, flow: http.HTTPFlow) -> None:
        if not _client_is_non_loopback(flow.client_conn.peername):
            return
        if _is_blocked_literal_destination(flow.request.host, flow.request.port):
            flow.response = http.Response.make(403, BLOCK_BODY, {"Content-Type": "text/plain"})

    def request(self, flow: http.HTTPFlow) -> None:
        if not _client_is_non_loopback(flow.client_conn.peername):
            return
        if _is_blocked_literal_destination(flow.request.host, flow.request.port):
            flow.response = http.Response.make(403, BLOCK_BODY, {"Content-Type": "text/plain"})

    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        if not _client_is_non_loopback(data.client.peername):
            return
        addr = data.server.address
        if not addr:
            return
        host, port = addr[0], addr[1]
        if _is_blocked_literal_destination(host, port):
            data.server.error = BLOCK_ERR
            return
        # Resolve hostnames asynchronously to block DNS-rebinding records pointing to loopback.
        if _parse_ip(host) is None:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError:
                return
            for info in infos:
                sockaddr = info[4]
                if sockaddr:
                    resolved_ip = _parse_ip(str(sockaddr[0]))
                    if _is_loopback_or_unspecified_ip(resolved_ip):
                        data.server.error = BLOCK_ERR
                        return


addons = [_LANLoopbackGuard()]
`

func ensureLANLoopbackGuardScript() (string, error) {
	dir := getControllerDataDirectory()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("create controller data dir: %w", err)
	}
	target := filepath.Join(dir, "lan_loopback_guard.py")
	if existing, err := os.ReadFile(target); err == nil && string(existing) == lanLoopbackGuardAddonSource {
		return target, nil
	}
	tmp, err := os.CreateTemp(dir, "lan_loopback_guard-*.py.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp LAN guard addon: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(lanLoopbackGuardAddonSource); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write LAN guard addon: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close LAN guard addon: %w", err)
	}
	if err := os.Chmod(tmpPath, 0644); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod LAN guard addon: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("install LAN guard addon: %w", err)
	}
	logDiagInfo("mitm", "installed LAN loopback guard addon at %s", target)
	return target, nil
}

func profileOptionOrDefault(opts map[string]string, targetKey, fallback string) string {
	keys := make([]string, 0, len(opts))
	for k := range opts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.EqualFold(strings.TrimSpace(k), targetKey) {
			return strings.TrimSpace(opts[k])
		}
	}
	return fallback
}

func buildMitmArgs(useWebUI bool, logPath string, profile ServiceProfile) ([]string, error) {
	listenHost := effectiveProxyListenHostForProfile(profile)
	listenPort := profileOptionOrDefault(profile.SetOptions, "listen_port", proxyPort)
	args := []string{
		"--set", "confdir=" + getMitmHomeDirectory(),
		"--set", "listen_host=" + listenHost,
		"--set", "listen_port=" + listenPort,
	}

	if useWebUI {
		webCfg := effectiveWebConfigForProfile(profile)
		args = append(args,
			"--set", "web_host="+webCfg.Host,
			"--set", "web_port="+webCfg.Port,
			"--set", "web_password="+webCfg.Password,
			"--no-web-open-browser",
		)
	}

	if profile.Mode != "" {
		args = append(args, "--mode", profile.Mode)
	}

	if isEffectiveLANListenHost(profile) {
		guardPath, err := ensureLANLoopbackGuardScript()
		if err != nil {
			return nil, fmt.Errorf("prepare LAN loopback guard addon: %w", err)
		}
		args = append(args, "-s", guardPath)
	}

	for _, scriptPath := range profile.ScriptPaths {
		if _, err := os.Stat(scriptPath); err != nil {
			return nil, fmt.Errorf("profile %q has missing script %q", profile.Name, scriptPath)
		}
		args = append(args, "-s", scriptPath)
	}

	keys := make([]string, 0, len(profile.SetOptions))
	for key := range profile.SetOptions {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	seenLower := map[string]bool{
		"confdir":     true,
		"listen_host": true,
		"listen_port": true,
	}
	if useWebUI {
		seenLower["web_host"] = true
		seenLower["web_port"] = true
		seenLower["web_password"] = true
	}

	for _, key := range keys {
		trimmedKey := strings.TrimSpace(key)
		lowerKey := strings.ToLower(trimmedKey)
		if trimmedKey == "" || seenLower[lowerKey] {
			continue
		}
		seenLower[lowerKey] = true
		value := profile.SetOptions[key]
		args = append(args, "--set", fmt.Sprintf("%s=%s", trimmedKey, value))
	}

	args = append(args, "-w", logPath)
	return args, nil
}
