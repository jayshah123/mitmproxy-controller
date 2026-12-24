package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	androidPhysicalPollInterval = 6 * time.Second
	androidAdbCommandTimeout    = 8 * time.Second
	androidDownloadCertPath     = "/sdcard/Download/mitmproxy-ca-cert.crt"
)

// PhysicalAndroidDevice describes a connected physical Android device discovered via adb.
type PhysicalAndroidDevice struct {
	Serial           string `json:"serial"`
	State            string `json:"state"` // "device", "unauthorized", "offline"
	Model            string `json:"model,omitempty"`
	AndroidVersion   string `json:"android_version,omitempty"`
	APILevel         string `json:"api_level,omitempty"`
	ProxyEnabled     bool   `json:"proxy_enabled"`
	ProxyValue       string `json:"proxy_value,omitempty"`
	USBReverseActive bool   `json:"usb_reverse_active"`
	WiFiIP           string `json:"wifi_ip,omitempty"`
}

func (d PhysicalAndroidDevice) Online() bool {
	return d.State == "device"
}

func (d PhysicalAndroidDevice) DisplayName() string {
	base := d.Serial
	if d.Model != "" {
		base = fmt.Sprintf("%s (%s)", d.Model, d.Serial)
	}
	if !d.Online() && d.State != "" {
		return fmt.Sprintf("%s [%s]", base, d.State)
	}
	if d.AndroidVersion != "" {
		return fmt.Sprintf("%s · Android %s", base, d.AndroidVersion)
	}
	return base
}

func (d PhysicalAndroidDevice) ExpectedUSBProxyTarget() string {
	return fmt.Sprintf("%s:%s", proxyHost, proxyPort)
}

func (d PhysicalAndroidDevice) IsUSBProxyConfigured() bool {
	return d.ProxyEnabled && d.ProxyValue == d.ExpectedUSBProxyTarget() && d.USBReverseActive
}

// IsStaleUSBProxy reports when global http_proxy is still pointing at 127.0.0.1:<port>
// (e.g. after unplugging or rebooting the phone) while the adb reverse tunnel is gone,
// leaving the phone with no internet access until disabled or re-enabled.
func (d PhysicalAndroidDevice) IsStaleUSBProxy() bool {
	return d.Online() && d.ProxyEnabled && d.ProxyValue == d.ExpectedUSBProxyTarget() && !d.USBReverseActive
}

func (d PhysicalAndroidDevice) ProxySummary(lanIP string) string {
	if !d.Online() {
		if d.State == "unauthorized" {
			return "Unlock phone & tap Allow USB debugging"
		}
		return fmt.Sprintf("Device %s — wait or reconnect USB", d.State)
	}
	switch {
	case d.IsUSBProxyConfigured():
		return fmt.Sprintf("Proxy: ✓ USB Reverse (%s)", d.ProxyValue)
	case d.IsStaleUSBProxy():
		return fmt.Sprintf("Proxy: ⚠ Stuck at %s (tunnel lost — Disable or Re-enable)", d.ProxyValue)
	case d.ProxyEnabled && lanIP != "" && d.ProxyValue == formatLANProxyAddress(lanIP):
		return fmt.Sprintf("Proxy: ✓ Global Wi-Fi (%s)", d.ProxyValue)
	case d.ProxyEnabled:
		return fmt.Sprintf("Proxy: Custom (%s)", truncateMenuText(d.ProxyValue, 26))
	default:
		return "Proxy: ○ Global proxy off"
	}
}

func (d PhysicalAndroidDevice) CapabilitiesTooltip() string {
	if !d.Online() {
		return "Authorize USB debugging on this Android device so adb can read and configure its proxy."
	}
	return "Physical Android (unrooted): 1-click USB proxy via adb reverse + global http_proxy works without root (disable before unplugging USB so phone keeps internet). User CA certs work in Chrome/browsers and debug apps with network_security_config; stock release apps on Android 7+ ignore User CAs."
}

func isValidAdbSerial(serial string) bool {
	if serial == "" || len(serial) > 128 || strings.HasPrefix(serial, "-") {
		return false
	}
	for _, r := range serial {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func isKnownOnlinePhysicalAndroid(serial string) bool {
	return appDeviceRegistry.IsKnownOnlineAndroid(serial)
}

func hasAnyPhysicalAndroidUSBProxy() bool {
	return appDeviceRegistry.HasAnyAndroidUSBProxy()
}

var (
	androidOpMuMapLock sync.Mutex
	androidOpMuMap     = map[string]*sync.Mutex{}
)

// lockAndroidDeviceOp serializes all adb proxy/cert mutations for a given serial
// across both systray menu actions and desktop browser API handlers.
func lockAndroidDeviceOp(serial string) func() {
	androidOpMuMapLock.Lock()
	mu, ok := androidOpMuMap[serial]
	if !ok {
		mu = &sync.Mutex{}
		androidOpMuMap[serial] = mu
	}
	androidOpMuMapLock.Unlock()
	mu.Lock()
	return mu.Unlock
}

func runAdbContext(parent context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	p, err := adbAvailable()
	if err != nil {
		return nil, err
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, args...)
	hideCmdWindow(cmd)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("adb command timed out after %s", timeout)
	}
	return out, err
}

func runAdbTimeout(timeout time.Duration, args ...string) ([]byte, error) {
	return runAdbContext(context.Background(), timeout, args...)
}

func parsePhysicalAndroidStateOutput(out string) (androidVer, apiLevel, proxyVal, wifiIP string, proxyEnabled bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "PROXY="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "PROXY="))
			if val != "" && val != "null" && val != ":0" {
				proxyEnabled = true
				proxyVal = val
			}
		case strings.HasPrefix(line, "REL="):
			androidVer = strings.TrimSpace(strings.TrimPrefix(line, "REL="))
		case strings.HasPrefix(line, "SDK="):
			apiLevel = strings.TrimSpace(strings.TrimPrefix(line, "SDK="))
		case strings.HasPrefix(line, "WIFI_IP="):
			ip := strings.TrimSpace(strings.TrimPrefix(line, "WIFI_IP="))
			if idx := strings.Index(ip, "/"); idx > 0 {
				ip = ip[:idx]
			}
			if !isLoopbackIPString(ip) && ipv4Pattern.MatchString(ip) {
				wifiIP = ipv4Pattern.FindString(ip)
			}
		}
	}
	return androidVer, apiLevel, proxyVal, wifiIP, proxyEnabled
}

// parseAdbReverseMapping parses `adb reverse --list` and returns whether remoteSpec
// (`tcp:<port>`) is mapped, plus the current host target (e.g. `tcp:8899`).
func parseAdbReverseMapping(out, port string) (exists bool, targetSpec string) {
	remote := "tcp:" + strings.TrimSpace(port)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == remote {
			return true, fields[2]
		}
	}
	return false, ""
}

func parseAdbReverseListOutput(out, port string) bool {
	exists, target := parseAdbReverseMapping(out, port)
	return exists && target == "tcp:"+strings.TrimSpace(port)
}

func inspectPhysicalAndroidDevice(ctx context.Context, info AdbDeviceInfo) PhysicalAndroidDevice {
	dev := PhysicalAndroidDevice{
		Serial: info.Serial,
		State:  info.State,
		Model:  info.Model,
	}
	if info.State != "device" || !isValidAdbSerial(info.Serial) {
		return dev
	}

	// Detect Wi-Fi IP via default route first (handles wlan0, wlan1, swlan0, etc.), falling back to wlan0.
	script := `P=$(settings get global http_proxy 2>/dev/null || true); REL=$(getprop ro.build.version.release 2>/dev/null || true); SDK=$(getprop ro.build.version.sdk 2>/dev/null || true); WIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true); if [ -z "$WIP" ]; then WIP=$(ip -4 addr show wlan0 2>/dev/null | awk '/inet /{print $2; exit}' || true); fi; printf 'PROXY=%s\nREL=%s\nSDK=%s\nWIFI_IP=%s\n' "$P" "$REL" "$SDK" "$WIP"`
	if out, err := runAdbContext(ctx, androidAdbCommandTimeout, "-s", info.Serial, "shell", script); err == nil {
		rel, sdk, pval, wip, pen := parsePhysicalAndroidStateOutput(string(out))
		dev.AndroidVersion = rel
		dev.APILevel = sdk
		dev.ProxyValue = pval
		dev.ProxyEnabled = pen
		dev.WiFiIP = wip
	}

	if revOut, err := runAdbContext(ctx, androidAdbCommandTimeout, "-s", info.Serial, "reverse", "--list"); err == nil {
		dev.USBReverseActive = parseAdbReverseListOutput(string(revOut), proxyPort)
	}

	return dev
}

// enablePhysicalAndroidUSBProxy forwards tcp:8899 from the Android phone over USB
// to the host's mitmproxy and configures Android's global http_proxy without root.
// Serialized per serial and rolls back newly-created adb reverse mappings if settings put fails.
func enablePhysicalAndroidUSBProxy(serial string) (string, error) {
	if !isValidAdbSerial(serial) {
		return "", fmt.Errorf("invalid Android device serial %q", serial)
	}
	unlock := lockAndroidDeviceOp(serial)
	defer unlock()
	if _, err := adbAvailable(); err != nil {
		return "", err
	}

	spec := "tcp:" + proxyPort
	createdReverse := false
	if revOut, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "reverse", "--list"); err == nil {
		exists, existingTarget := parseAdbReverseMapping(string(revOut), proxyPort)
		if exists && existingTarget != spec {
			return "", fmt.Errorf("device port %s is already reversed to %s on %s; remove that mapping first", spec, existingTarget, serial)
		}
		if !exists {
			if out, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "reverse", spec, spec); err != nil {
				return "", fmt.Errorf("adb reverse failed on %s: %s", serial, trimAdb(out, err))
			}
			createdReverse = true
		}
	} else {
		if out, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "reverse", spec, spec); err != nil {
			return "", fmt.Errorf("adb reverse failed on %s: %s", serial, trimAdb(out, err))
		}
		createdReverse = true
	}

	target := fmt.Sprintf("%s:%s", proxyHost, proxyPort)
	if out, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "shell", "settings", "put", "global", "http_proxy", target); err != nil {
		if createdReverse {
			_, _ = runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "reverse", "--remove", spec)
		}
		return "", fmt.Errorf("failed to enable proxy on %s: %s", serial, trimAdb(out, err))
	}
	refreshSinglePhysicalAndroidDevice(serial)
	triggerAndroidPhysicalRefresh()
	return fmt.Sprintf("USB proxy enabled on %s (adb reverse %s → host; disable before unplugging or rebooting)", serial, target), nil
}

// disablePhysicalAndroidProxy clears Android's global http_proxy and removes the
// adb reverse tunnel for proxyPort. Serialized per serial.
func disablePhysicalAndroidProxy(serial string) (string, error) {
	if !isValidAdbSerial(serial) {
		return "", fmt.Errorf("invalid Android device serial %q", serial)
	}
	unlock := lockAndroidDeviceOp(serial)
	defer unlock()
	if _, err := adbAvailable(); err != nil {
		return "", err
	}
	if out, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"); err != nil {
		return "", fmt.Errorf("failed to disable proxy on %s: %s", serial, trimAdb(out, err))
	}
	// Remove reverse mapping only if it points to our proxyPort.
	if revOut, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "reverse", "--list"); err == nil {
		if parseAdbReverseListOutput(string(revOut), proxyPort) {
			if out, remErr := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "reverse", "--remove", "tcp:"+proxyPort); remErr != nil {
				logDiagWarn("android-physical", "cleared global http_proxy on %s, but adb reverse --remove failed: %s", serial, trimAdb(out, remErr))
			}
		}
	}
	refreshSinglePhysicalAndroidDevice(serial)
	triggerAndroidPhysicalRefresh()
	return fmt.Sprintf("Proxy disabled on %s", serial), nil
}

// refreshSinglePhysicalAndroidDevice updates just the mutated device in the registry
// without blocking on a full multi-device adb sweep.
func refreshSinglePhysicalAndroidDevice(serial string) {
	var model string
	devs, _, _ := appDeviceRegistry.GetAndroidDevices()
	for _, d := range devs {
		if d.Serial == serial {
			model = d.Model
			break
		}
	}
	updated := inspectPhysicalAndroidDevice(context.Background(), AdbDeviceInfo{
		Serial: serial,
		State:  "device",
		Model:  model,
	})
	appDeviceRegistry.UpdateSingleAndroidDevice(updated)
}

// pushCACertToPhysicalAndroid copies mitmproxy's public CA cert (guaranteed PEM) to
// /sdcard/Download/mitmproxy-ca-cert.crt, triggers MediaScanner, and opens Security settings.
func pushCACertToPhysicalAndroid(serial string) (string, error) {
	if !isValidAdbSerial(serial) {
		return "", fmt.Errorf("invalid Android device serial %q", serial)
	}
	unlock := lockAndroidDeviceOp(serial)
	defer unlock()
	if _, err := adbAvailable(); err != nil {
		return "", err
	}
	pemBytes, err := readMitmproxyPublicCertPEM()
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("CA cert not found; start mitmproxy first to generate it")
		}
		return "", fmt.Errorf("unable to read CA cert: %w", err)
	}

	tmpCert, err := os.CreateTemp("", "mitmproxy-ca-cert-*.crt")
	if err != nil {
		return "", fmt.Errorf("create temp CA cert: %w", err)
	}
	tmpPath := tmpCert.Name()
	if _, wErr := tmpCert.Write(pemBytes); wErr != nil {
		_ = tmpCert.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write temp CA cert: %w", wErr)
	}
	_ = tmpCert.Close()
	defer os.Remove(tmpPath)

	if out, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "push", tmpPath, androidDownloadCertPath); err != nil {
		return "", fmt.Errorf("adb push CA cert failed on %s: %s", serial, trimAdb(out, err))
	}
	// Best-effort MediaScanner broadcast so Downloads pickers list the file immediately.
	_, _ = runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "shell", "am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", "file://"+androidDownloadCertPath)
	// Best-effort launch Android Security Settings so user can immediately tap Install CA cert.
	if out, err := runAdbTimeout(androidAdbCommandTimeout, "-s", serial, "shell", "am", "start", "-a", "android.settings.SECURITY_SETTINGS"); err != nil {
		logDiagWarn("android-physical", "pushed CA cert to %s, but opening Security settings failed: %s", serial, trimAdb(out, err))
	}
	return fmt.Sprintf("Pushed mitmproxy-ca-cert.crt to Downloads on %s — install via Security → Install CA cert", serial), nil
}

var appAndroidPhysicalPoller = newAsyncPoller()

func startAndroidPhysicalPoller() {
	appAndroidPhysicalPoller.Start(androidPhysicalPollInterval, true, refreshPhysicalAndroidDevicesWithContext)
}

func stopAndroidPhysicalPoller() {
	appAndroidPhysicalPoller.Stop()
}

func triggerAndroidPhysicalRefresh() {
	appAndroidPhysicalPoller.Trigger()
}

func getCachedPhysicalAndroidDevices() ([]PhysicalAndroidDevice, bool, string) {
	return appDeviceRegistry.GetAndroidDevices()
}

func refreshPhysicalAndroidDevices() {
	refreshPhysicalAndroidDevicesWithContext(context.Background(), 0)
}

func refreshPhysicalAndroidDevicesWithContext(ctx context.Context, pollerGen uint64) {
	commit := func(devices []PhysicalAndroidDevice, adbFound bool, lastErr string) {
		if !appAndroidPhysicalPoller.IsCurrentGen(pollerGen) {
			return
		}
		appDeviceRegistry.UpdateAndroidDevices(devices, adbFound, lastErr)
	}

	p := adbPath()
	if p == "" {
		commit(nil, false, "")
		return
	}

	out, err := runAdbContext(ctx, androidAdbCommandTimeout, "devices", "-l")
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		msg := fmt.Sprintf("adb devices failed: %s", trimAdb(out, err))
		logDiagOnce("android-physical-adb-err", "WARN", "android-physical", "%s", msg)
		commit(nil, true, msg)
		return
	}
	clearDiagOnce("android-physical-adb-err")

	discovery := parseAdbDevicesOutput(string(out))
	devices := make([]PhysicalAndroidDevice, len(discovery.PhysicalDevices))
	var wg sync.WaitGroup
	for i, d := range discovery.PhysicalDevices {
		wg.Add(1)
		go func(idx int, info AdbDeviceInfo) {
			defer wg.Done()
			devices[idx] = inspectPhysicalAndroidDevice(ctx, info)
		}(i, d)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	if len(devices) > 0 {
		parts := make([]string, 0, len(devices))
		for _, d := range devices {
			proxyDesc := "off"
			if d.ProxyEnabled {
				proxyDesc = d.ProxyValue
			}
			parts = append(parts, fmt.Sprintf("%s [%s, Android %s, proxy=%s, usb_reverse=%t, wifi=%s]", d.Serial, d.State, d.AndroidVersion, proxyDesc, d.USBReverseActive, d.WiFiIP))
			if d.IsStaleUSBProxy() {
				logDiagOnce("android-stale-usb-"+d.Serial, "WARN", "android-physical", "stale USB proxy on %s: global http_proxy=%s while adb reverse tunnel is inactive (disable or re-enable proxy to restore internet)", d.Serial, d.ProxyValue)
			} else {
				clearDiagOnce("android-stale-usb-" + d.Serial)
			}
		}
		logDiagOnce("android-physical-devices", "INFO", "android-physical", "connected physical Android device(s): %s", strings.Join(parts, "; "))
	} else {
		clearDiagOnce("android-physical-devices")
	}

	commit(devices, true, "")
}
