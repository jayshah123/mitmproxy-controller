package main

import (
	"bufio"
	"crypto/md5"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Special host alias inside the Android emulator that points to the host machine's loopback.
const androidEmulatorHostAlias = "10.0.2.2"

type BootedEmulator struct {
	Serial string // e.g. "emulator-5554"
	AVD    string // e.g. "Pixel_5_API_31"
	Model  string // e.g. "sdk_gphone_x86_64"
}

type AdbDeviceInfo struct {
	Serial    string
	State     string // "device", "offline", "unauthorized", etc.
	Model     string
	Transport string // "usb", "wifi", or ""
}

func (d AdbDeviceInfo) DisplayName() string {
	if d.Model != "" {
		return fmt.Sprintf("%s (%s)", d.Model, d.Serial)
	}
	return d.Serial
}

type AdbDiscovery struct {
	Emulators        []BootedEmulator
	OfflineEmulators []AdbDeviceInfo
	PhysicalDevices  []AdbDeviceInfo
}

type EmulatorState struct {
	CertInstalled bool
	ProxyEnabled  bool
	ProxyValue    string
	APILevel      string
	BuildType     string
	Debuggable    bool
	BuildKnown    bool
}

func (s EmulatorState) CanRoot() bool {
	if !s.BuildKnown {
		return true
	}
	return s.Debuggable || s.BuildType == "userdebug" || s.BuildType == "eng"
}

func (s EmulatorState) RootTitle(displayName string) string {
	if s.BuildKnown && !s.CanRoot() {
		return displayName + " [No Root]"
	}
	return displayName
}

func (s EmulatorState) CapabilitiesSummary() string {
	if !s.BuildKnown {
		return "Checking emulator capabilities..."
	}
	var parts []string
	if s.APILevel != "" {
		parts = append(parts, "API "+s.APILevel)
	}
	if !s.CanRoot() {
		parts = append(parts, "Play Store / user", "Proxy only (no root)")
	} else {
		build := s.BuildType
		if build == "" {
			build = "rootable"
		}
		parts = append(parts, build, "CA + Proxy supported")
	}
	return strings.Join(parts, " · ")
}

func (s EmulatorState) CapabilitiesTooltip() string {
	if !s.BuildKnown {
		return "Querying Android build properties via adb"
	}
	if !s.CanRoot() {
		return "Google Play / user builds block adb root, so system CA certificates cannot be installed. Global HTTP proxy still works. Use a Google APIs (userdebug) AVD for HTTPS interception."
	}
	return "System CA install uses an in-memory tmpfs overlay (+ Conscrypt APEX on API 34+ and Chrome user store). No -writable-system needed. Rebooting clears the system CA; apps with custom SSL pinning will still reject proxied traffic."
}

func emulatorProxyTarget() string {
	return fmt.Sprintf("%s:%s", androidEmulatorHostAlias, proxyPort)
}

func (e BootedEmulator) DisplayName() string {
	switch {
	case e.AVD != "" && e.AVD != e.Serial:
		return fmt.Sprintf("%s (%s)", e.AVD, e.Serial)
	case e.Model != "":
		return fmt.Sprintf("%s (%s)", e.Model, e.Serial)
	default:
		return e.Serial
	}
}

// adbPath finds the adb binary on disk. Returns "" if not found.
func adbPath() string {
	if p, err := exec.LookPath("adb"); err == nil {
		return p
	}

	var candidates []string
	for _, env := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if root := os.Getenv(env); root != "" {
			candidates = append(candidates, filepath.Join(root, "platform-tools", adbBinaryName()))
		}
	}

	if home, err := os.UserHomeDir(); err == nil {
		switch runtime.GOOS {
		case "darwin":
			candidates = append(candidates, filepath.Join(home, "Library", "Android", "sdk", "platform-tools", adbBinaryName()))
		case "windows":
			if local := os.Getenv("LOCALAPPDATA"); local != "" {
				candidates = append(candidates, filepath.Join(local, "Android", "Sdk", "platform-tools", adbBinaryName()))
			}
			candidates = append(candidates, filepath.Join(home, "AppData", "Local", "Android", "Sdk", "platform-tools", adbBinaryName()))
		default:
			candidates = append(candidates, filepath.Join(home, "Android", "Sdk", "platform-tools", adbBinaryName()))
		}
	}

	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func adbBinaryName() string {
	if runtime.GOOS == "windows" {
		return "adb.exe"
	}
	return "adb"
}

func adbAvailable() (string, error) {
	p := adbPath()
	if p == "" {
		return "", fmt.Errorf("adb not found in PATH or Android SDK install locations")
	}
	return p, nil
}

func runAdb(args ...string) ([]byte, error) {
	p, err := adbAvailable()
	if err != nil {
		return nil, err
	}
	return exec.Command(p, args...).CombinedOutput()
}

func parseAdbDevicesOutput(out string) AdbDiscovery {
	var discovery AdbDiscovery
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		serial := fields[0]
		state := fields[1]
		model := ""
		hasUSBField := false
		for _, f := range fields[2:] {
			if strings.HasPrefix(f, "model:") {
				model = strings.TrimPrefix(f, "model:")
			} else if strings.HasPrefix(f, "usb:") {
				hasUSBField = true
			}
		}
		transport := "usb"
		if strings.Contains(serial, ":") || strings.Contains(serial, "_adb-tls-connect") {
			transport = "wifi"
		} else if hasUSBField {
			transport = "usb"
		}

		if strings.HasPrefix(serial, "emulator-") {
			if state == "device" {
				discovery.Emulators = append(discovery.Emulators, BootedEmulator{
					Serial: serial,
					Model:  model,
				})
			} else {
				discovery.OfflineEmulators = append(discovery.OfflineEmulators, AdbDeviceInfo{
					Serial:    serial,
					State:     state,
					Model:     model,
					Transport: transport,
				})
			}
			continue
		}

		discovery.PhysicalDevices = append(discovery.PhysicalDevices, AdbDeviceInfo{
			Serial:    serial,
			State:     state,
			Model:     model,
			Transport: transport,
		})
	}
	return discovery
}

func discoverAdbTargets() (AdbDiscovery, error) {
	p := adbPath()
	if p == "" {
		// Treat missing adb as "no emulators" rather than an error so the
		// menu doesn't constantly show an error on machines without Android tooling.
		return AdbDiscovery{}, nil
	}

	out, err := exec.Command(p, "devices", "-l").CombinedOutput()
	if err != nil {
		return AdbDiscovery{}, fmt.Errorf("adb devices failed: %s", strings.TrimSpace(string(out)))
	}

	discovery := parseAdbDevicesOutput(string(out))
	for i := range discovery.Emulators {
		discovery.Emulators[i].AVD = emulatorAVDName(p, discovery.Emulators[i].Serial)
	}

	sort.Slice(discovery.Emulators, func(i, j int) bool {
		if discovery.Emulators[i].AVD != discovery.Emulators[j].AVD {
			return discovery.Emulators[i].AVD < discovery.Emulators[j].AVD
		}
		return discovery.Emulators[i].Serial < discovery.Emulators[j].Serial
	})
	sort.Slice(discovery.OfflineEmulators, func(i, j int) bool {
		return discovery.OfflineEmulators[i].Serial < discovery.OfflineEmulators[j].Serial
	})
	sort.Slice(discovery.PhysicalDevices, func(i, j int) bool {
		return discovery.PhysicalDevices[i].Serial < discovery.PhysicalDevices[j].Serial
	})

	return discovery, nil
}

func listBootedEmulators() ([]BootedEmulator, error) {
	discovery, err := discoverAdbTargets()
	if err != nil {
		return nil, err
	}
	return discovery.Emulators, nil
}

func emulatorAVDName(adb, serial string) string {
	out, err := exec.Command(adb, "-s", serial, "emu", "avd", "name").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "OK" {
			continue
		}
		return line
	}
	return ""
}

// subjectHashOld implements OpenSSL's `-subject_hash_old` algorithm: MD5 of the
// DER-encoded subject, first 4 bytes as little-endian uint32, formatted as 8 hex chars.
// Android's /system/etc/security/cacerts uses this filename convention: <hash>.0
func subjectHashOld(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("invalid PEM data")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse certificate: %w", err)
	}
	sum := md5.Sum(cert.RawSubject)
	val := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x", val), nil
}

func mitmproxyCertExists() bool {
	_, err := os.Stat(getMitmproxyCertPath())
	return err == nil
}

func mitmproxyCertFilename() (string, error) {
	certPath := getMitmproxyCertPath()
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	hash, err := subjectHashOld(certPEM)
	if err != nil {
		return "", fmt.Errorf("compute cert hash: %w", err)
	}
	return hash + ".0", nil
}

func isAdbRootRejected(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "cannot run as root") ||
		strings.Contains(lower, "production builds")
}

// buildEmulatorCertInstallScript returns a POSIX/mksh script executed via `adb shell`
// as root. It installs the pushed CA cert without requiring `adb remount` or
// `-writable-system`:
//   - Mounts a tmpfs overlay over /system/etc/security/cacerts preserving existing CAs
//     and SELinux labels (works on Android 7–13 and legacy readers on Android 14+).
//   - On Android 14+ (API 34+), bind-mounts that tmpfs onto /apex/com.android.conscrypt/cacerts
//     in init and across all active mount namespaces via nsenter (zygote, zygote64,
//     webview_zygote, system_server, and running apps).
//   - Also copies the cert into /data/misc/user/0/cacerts-added so browsers using
//     Chrome Root Store (Chrome 133+) trust it alongside Android apps.
func buildEmulatorCertInstallScript(certName string) string {
	return fmt.Sprintf(`set -eu
CERT_NAME='%s'
CERT_SRC="/data/local/tmp/$CERT_NAME"
SYS_DIR="/system/etc/security/cacerts"
APEX_DIR="/apex/com.android.conscrypt/cacerts"
USER_DIR="/data/misc/user/0/cacerts-added"
STAGE="/data/local/tmp/mitmproxy-cacerts-$$"
trap 'rm -rf "$STAGE" "$CERT_SRC"' EXIT

if [ -d "$APEX_DIR" ]; then
  SRC_DIR="$APEX_DIR"
else
  SRC_DIR="$SYS_DIR"
fi

CTX="$(ls -Zd "$SRC_DIR" 2>/dev/null | awk '{print $1}')"
case "$CTX" in
  u:object_r:*) ;;
  *) CTX="u:object_r:system_file:s0" ;;
esac

mkdir -p "$STAGE"
cp "$SRC_DIR"/* "$STAGE"/ 2>/dev/null || true
cp "$CERT_SRC" "$STAGE/$CERT_NAME"

if ! grep -q " $SYS_DIR .* tmpfs " /proc/1/mountinfo 2>/dev/null; then
  mount -t tmpfs tmpfs "$SYS_DIR"
fi
cp "$STAGE"/* "$SYS_DIR"/
chown root:root "$SYS_DIR" "$SYS_DIR"/*
chmod 755 "$SYS_DIR"
chmod 644 "$SYS_DIR"/*
chcon "$CTX" "$SYS_DIR" "$SYS_DIR"/* 2>/dev/null || true

if [ -d "$APEX_DIR" ]; then
  if ! grep -q " $APEX_DIR .* tmpfs " /proc/1/mountinfo 2>/dev/null; then
    mount --bind "$SYS_DIR" "$APEX_DIR"
  fi

  if command -v nsenter >/dev/null 2>&1; then
    MOUNT_BIN="$(command -v mount 2>/dev/null || echo /system/bin/mount)"
    INIT_NS="$(readlink /proc/1/ns/mnt 2>/dev/null || true)"
    SEEN_NS=" $INIT_NS "
    for NS_PATH in /proc/[0-9]*/ns/mnt; do
      PID="${NS_PATH#/proc/}"
      PID="${PID%%/ns/mnt}"
      NS="$(readlink "$NS_PATH" 2>/dev/null || true)"
      [ -n "$NS" ] || continue
      case "$SEEN_NS" in
        *" $NS "*) continue ;;
      esac
      SEEN_NS="$SEEN_NS$NS "
      if ! grep -q " $APEX_DIR .* tmpfs " "/proc/$PID/mountinfo" 2>/dev/null; then
        nsenter --mount="$NS_PATH" -- "$MOUNT_BIN" --bind "$SYS_DIR" "$APEX_DIR" 2>/dev/null || true
      fi
    done
  fi
fi

if [ -d "/data/misc/user/0" ]; then
  USER_CTX="$(ls -Zd /data/misc/user/0 2>/dev/null | awk '{print $1}')"
  mkdir -p "$USER_DIR"
  cp "$CERT_SRC" "$USER_DIR/$CERT_NAME"
  chown system:everybody "$USER_DIR" "$USER_DIR/$CERT_NAME" 2>/dev/null || chown system:system "$USER_DIR" "$USER_DIR/$CERT_NAME" 2>/dev/null || true
  chmod 755 "$USER_DIR"
  chmod 644 "$USER_DIR/$CERT_NAME"
  case "$USER_CTX" in
    u:object_r:*) chcon "$USER_CTX" "$USER_DIR" "$USER_DIR/$CERT_NAME" 2>/dev/null || true ;;
  esac
fi

test -f "$SRC_DIR/$CERT_NAME"
`, certName)
}

func installAndTrustCACertificateOnEmulator(serial string) (string, error) {
	if _, err := adbAvailable(); err != nil {
		return "", err
	}

	certPath := getMitmproxyCertPath()
	certName, err := mitmproxyCertFilename()
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("CA cert not found; start mitmproxy first to generate it")
		}
		return "", fmt.Errorf("failed to prepare CA cert: %v", err)
	}

	// 1. Restart adbd as root. Note: `adb root` exits 0 on Google Play / production
	// builds while printing "adbd cannot run as root in production builds", so we
	// must inspect both output and `id -u`.
	rootOut, err := runAdb("-s", serial, "root")
	if isAdbRootRejected(string(rootOut)) {
		return "", fmt.Errorf("cannot root %s (Google Play / user image); use a Google APIs (userdebug) AVD", serial)
	}
	if err != nil {
		return "", fmt.Errorf("adb root failed on %s: %s", serial, trimAdb(rootOut, err))
	}

	// adb root restarts adbd; wait for it to reconnect.
	if out, err := runAdb("-s", serial, "wait-for-device"); err != nil {
		return "", fmt.Errorf("wait-for-device failed on %s: %s", serial, trimAdb(out, err))
	}

	uidOut, err := runAdb("-s", serial, "shell", "id -u")
	if err != nil || strings.TrimSpace(string(uidOut)) != "0" {
		return "", fmt.Errorf("emulator %s is not running as root; use a Google APIs (userdebug) AVD", serial)
	}

	// 2. Push the certificate to /data/local/tmp (no /system remount needed).
	tmpTarget := "/data/local/tmp/" + certName
	if out, err := runAdb("-s", serial, "push", certPath, tmpTarget); err != nil {
		return "", fmt.Errorf("adb push failed on %s: %s", serial, trimAdb(out, err))
	}

	// 3. Install into system CA store (tmpfs + Conscrypt APEX on API 34+) and user CA store.
	script := buildEmulatorCertInstallScript(certName)
	if out, err := runAdb("-s", serial, "shell", script); err != nil {
		return "", fmt.Errorf("CA install failed on %s: %s", serial, trimAdb(out, err))
	}

	return fmt.Sprintf("CA certificate installed & trusted on %s (restart open apps if needed; re-apply after reboot).", serial), nil
}

func parseEmulatorStateOutput(out string) EmulatorState {
	var s EmulatorState
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "PROXY="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "PROXY="))
			if val != "" && val != "null" && val != ":0" {
				s.ProxyEnabled = true
				s.ProxyValue = val
			}
		case strings.HasPrefix(line, "CERT="):
			s.CertInstalled = strings.TrimSpace(strings.TrimPrefix(line, "CERT=")) == "1"
		case strings.HasPrefix(line, "SDK="):
			s.APILevel = strings.TrimSpace(strings.TrimPrefix(line, "SDK="))
		case strings.HasPrefix(line, "BUILD_TYPE="):
			s.BuildType = strings.TrimSpace(strings.TrimPrefix(line, "BUILD_TYPE="))
			if s.BuildType != "" {
				s.BuildKnown = true
			}
		case strings.HasPrefix(line, "DEBUGGABLE="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "DEBUGGABLE="))
			if val != "" {
				s.BuildKnown = true
				s.Debuggable = val == "1"
			}
		}
	}
	return s
}

func getEmulatorState(serial string) EmulatorState {
	certCheck := "C=0"
	if certName, err := mitmproxyCertFilename(); err == nil {
		certCheck = fmt.Sprintf(
			"if [ -d /apex/com.android.conscrypt/cacerts ]; then [ -f '/apex/com.android.conscrypt/cacerts/%s' ] && C=1 || C=0; else [ -f '/system/etc/security/cacerts/%s' ] && C=1 || C=0; fi",
			certName, certName,
		)
	}
	script := fmt.Sprintf(
		"P=$(settings get global http_proxy 2>/dev/null || true); SDK=$(getprop ro.build.version.sdk 2>/dev/null || true); BT=$(getprop ro.build.type 2>/dev/null || true); DBG=$(getprop ro.debuggable 2>/dev/null || true); %s; printf 'PROXY=%%s\\nCERT=%%s\\nSDK=%%s\\nBUILD_TYPE=%%s\\nDEBUGGABLE=%%s\\n' \"$P\" \"$C\" \"$SDK\" \"$BT\" \"$DBG\"",
		certCheck,
	)
	out, err := runAdb("-s", serial, "shell", script)
	if err != nil {
		return EmulatorState{}
	}
	return parseEmulatorStateOutput(string(out))
}

func isEmulatorCACertificateInstalled(serial string) bool {
	return getEmulatorState(serial).CertInstalled
}

func enableEmulatorProxy(serial string) (string, error) {
	if _, err := adbAvailable(); err != nil {
		return "", err
	}
	target := emulatorProxyTarget()
	if out, err := runAdb("-s", serial, "shell", "settings", "put", "global", "http_proxy", target); err != nil {
		return "", fmt.Errorf("failed to enable proxy on %s: %s", serial, trimAdb(out, err))
	}
	return fmt.Sprintf("Proxy enabled on %s (%s)", serial, target), nil
}

func disableEmulatorProxy(serial string) (string, error) {
	if _, err := adbAvailable(); err != nil {
		return "", err
	}
	// `settings put global http_proxy :0` is the documented way to clear the proxy.
	if out, err := runAdb("-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"); err != nil {
		return "", fmt.Errorf("failed to disable proxy on %s: %s", serial, trimAdb(out, err))
	}
	return fmt.Sprintf("Proxy disabled on %s", serial), nil
}

func isEmulatorProxyEnabled(serial string) bool {
	return getEmulatorState(serial).ProxyEnabled
}

func rebootEmulator(serial string) (string, error) {
	if _, err := adbAvailable(); err != nil {
		return "", err
	}
	if out, err := runAdb("-s", serial, "reboot"); err != nil {
		return "", fmt.Errorf("failed to reboot %s: %s", serial, trimAdb(out, err))
	}
	return fmt.Sprintf("Reboot requested for %s (re-apply CA cert after boot)", serial), nil
}

func formatDeviceListTooltip(devices []AdbDeviceInfo) string {
	names := make([]string, 0, len(devices))
	for _, d := range devices {
		if d.State != "" && d.State != "device" {
			names = append(names, fmt.Sprintf("%s [%s]", d.DisplayName(), d.State))
		} else {
			names = append(names, d.DisplayName())
		}
	}
	return strings.Join(names, ", ")
}

func truncateMenuText(s string, max int) string {
	runes := []rune(strings.TrimSpace(s))
	if max <= 1 || len(runes) <= max {
		return string(runes)
	}
	return string(runes[:max-1]) + "…"
}

func trimAdb(out []byte, err error) string {
	detail := strings.TrimSpace(string(out))
	if detail == "" {
		return err.Error()
	}
	return detail
}
