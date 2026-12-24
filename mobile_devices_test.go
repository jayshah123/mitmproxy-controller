package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildMitmArgsRespectsAllowLANAndEmitsSingleListenHost(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("APPDATA", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", tmpHome)
	withTempDiagLog(t)
	origLAN := isAllowLANEnabled()
	t.Cleanup(func() {
		stateMu.Lock()
		allowLANEnabled = origLAN
		stateMu.Unlock()
	})

	if pw := getMitmWebPassword(); len(pw) < 32 || pw == "mitmcontroller" {
		t.Fatalf("expected high-entropy random per-launch webPassword, got %q", pw)
	}

	profile := makeFallbackDefaultProfile()

	stateMu.Lock()
	allowLANEnabled = false
	stateMu.Unlock()
	argsOff, err := buildMitmArgs(true, "/tmp/test.mitm", profile)
	if err != nil {
		t.Fatalf("buildMitmArgs(off): %v", err)
	}
	joinedOff := strings.Join(argsOff, " ")
	if strings.Count(joinedOff, "listen_host=") != 1 || !strings.Contains(joinedOff, "listen_host=127.0.0.1") {
		t.Errorf("expected single listen_host=127.0.0.1 when LAN off, got %s", joinedOff)
	}
	if !strings.Contains(joinedOff, "web_host=127.0.0.1") {
		t.Errorf("expected web_host=127.0.0.1, got %s", joinedOff)
	}
	if strings.Contains(joinedOff, "lan_loopback_guard.py") {
		t.Errorf("did not expect lan_loopback_guard.py when LAN mode is off, got %s", joinedOff)
	}

	stateMu.Lock()
	allowLANEnabled = true
	stateMu.Unlock()
	argsOn, err := buildMitmArgs(true, "/tmp/test.mitm", profile)
	if err != nil {
		t.Fatalf("buildMitmArgs(on): %v", err)
	}
	joinedOn := strings.Join(argsOn, " ")
	if strings.Count(joinedOn, "listen_host=") != 1 || !strings.Contains(joinedOn, "listen_host=0.0.0.0") {
		t.Errorf("expected single listen_host=0.0.0.0 when LAN on, got %s", joinedOn)
	}
	if !strings.Contains(joinedOn, "web_host=127.0.0.1") {
		t.Errorf("web_host MUST stay 127.0.0.1 even when LAN is on, got %s", joinedOn)
	}
	if !strings.Contains(joinedOn, "lan_loopback_guard.py") {
		t.Errorf("expected lan_loopback_guard.py addon when LAN is on, got %s", joinedOn)
	}

	// Profile explicitly setting listen_host, listen_port, web_host, web_port, web_password
	// must NOT emit duplicate scalar --set keys (mitmproxy 12 rejects duplicate scalar options).
	overrideProfile := ServiceProfile{
		ID:       "custom-overrides",
		Name:     "Custom Overrides",
		FilePath: filepath.Join(t.TempDir(), "custom.yaml"),
		SetOptions: map[string]string{
			"listen_host":  "0.0.0.0",
			"listen_port":  "9099",
			"web_host":     "127.0.0.1",
			"web_port":     "9098",
			"web_password": "custom-profile-password",
		},
	}
	argsDupCheck, err := buildMitmArgs(true, "/tmp/test.mitm", overrideProfile)
	if err != nil {
		t.Fatalf("buildMitmArgs(overrideProfile): %v", err)
	}
	joinedDup := strings.Join(argsDupCheck, " ")
	for _, key := range []string{"listen_host=", "listen_port=", "web_host=", "web_port=", "web_password="} {
		if got := strings.Count(joinedDup, key); got != 1 {
			t.Errorf("expected exactly 1 %s flag (mitmproxy 12 rejects duplicates), got %d in: %s", key, got, joinedDup)
		}
	}
	if !strings.Contains(joinedDup, "listen_port=9099") || !strings.Contains(joinedDup, "web_port=9098") || !strings.Contains(joinedDup, "web_password=custom-profile-password") {
		t.Errorf("expected profile overrides to take effect in args: %s", joinedDup)
	}
}

func TestProfileListenHostAndModeCompatibility(t *testing.T) {
	p := ServiceProfile{
		ID:         "lan",
		Name:       "LAN",
		FilePath:   filepath.Join(t.TempDir(), "lan.yaml"),
		SetOptions: map[string]string{"listen_host": "0.0.0.0"},
	}
	populateProfileDerivedFields(&p)
	if !p.ProxyCompat {
		t.Errorf("expected listen_host=0.0.0.0 to remain proxy compatible; warnings=%v", p.Warnings)
	}
	if !profilePinsListenHost(p) || !isEffectiveLANListenHost(p) {
		t.Errorf("expected profile with listen_host=0.0.0.0 to report pinned & LAN effective")
	}

	pModeLAN := ServiceProfile{
		ID:       "mode-lan",
		Name:     "Mode LAN",
		FilePath: filepath.Join(t.TempDir(), "mode-lan.yaml"),
		Mode:     "regular@0.0.0.0:8899",
	}
	populateProfileDerivedFields(&pModeLAN)
	if !pModeLAN.ProxyCompat || !profilePinsListenHost(pModeLAN) || !isEffectiveLANListenHost(pModeLAN) {
		t.Errorf("expected regular@0.0.0.0:8899 to be detected as pinned LAN mode")
	}

	pModeBadPort := ServiceProfile{
		ID:       "mode-bad",
		Name:     "Mode Bad",
		FilePath: filepath.Join(t.TempDir(), "mode-bad.yaml"),
		Mode:     "regular@127.0.0.1:9999",
	}
	populateProfileDerivedFields(&pModeBadPort)
	if pModeBadPort.ProxyCompat {
		t.Errorf("expected regular@127.0.0.1:9999 to disable host proxy compat")
	}
}

func TestScoreLANInterfacePrefersPrimaryAndRespectsWindowsLocalArea(t *testing.T) {
	wifi := scoreLANInterface("en0", net.ParseIP("192.168.1.42").To4())
	winLAN := scoreLANInterface("Local Area Connection", net.ParseIP("192.168.1.50").To4())
	vpn := scoreLANInterface("utun3", net.ParseIP("10.8.0.2").To4())
	veth := scoreLANInterface("vEthernet (WSL)", net.ParseIP("172.25.0.1").To4())
	docker := scoreLANInterface("docker0", net.ParseIP("172.17.0.1").To4())

	if wifi <= vpn || wifi <= docker || wifi <= veth {
		t.Errorf("expected en0 (%d) > vpn (%d), docker (%d), veth (%d)", wifi, vpn, docker, veth)
	}
	if winLAN <= vpn {
		t.Errorf("Windows Local Area Connection (%d) must not be penalized like loopback (%d)", winLAN, vpn)
	}
	if isVirtualOrVPNInterface("Local Area Connection") {
		t.Errorf("Local Area Connection must not be treated as virtual/VPN")
	}
	if !isVirtualOrVPNInterface("lo0") || !isVirtualOrVPNInterface("utun4") || !isVirtualOrVPNInterface("vEthernet (Default Switch)") {
		t.Errorf("expected lo0/utun4/vEthernet to be recognized as virtual/VPN")
	}
	if isUsableLANIPv4(net.ParseIP("127.0.0.1")) || isUsableLANIPv4(net.ParseIP("169.254.10.5")) {
		t.Errorf("loopback and link-local must not be usable LAN IPs")
	}
}

func TestDetectPlatformFromUserAgentAvoidsFalsePositives(t *testing.T) {
	if got := detectPlatformFromUserAgent("axios/1.7.0"); got != "" {
		t.Errorf("axios must not be classified as %q", got)
	}
	if got := detectPlatformFromUserAgent("KioskBrowser/2.0"); got != "" {
		t.Errorf("KioskBrowser must not be classified as %q", got)
	}
	if got := detectPlatformFromUserAgent("MyMacApp/1.0 CFNetwork/1496.0.7 Darwin/23.5.0"); got != "" {
		t.Errorf("macOS CFNetwork UA must not be misclassified as %q", got)
	}
	if got := detectPlatformFromUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X)"); got != "ios" {
		t.Errorf("expected ios for iPhone UA, got %q", got)
	}
	if got := detectPlatformFromUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) CriOS/131.0"); got != "ios" {
		t.Errorf("expected ios for CriOS UA, got %q", got)
	}
	if got := detectPlatformFromUserAgent("Mozilla/5.0 (Linux; Android 15; Pixel 8) Chrome/131.0"); got != "android" {
		t.Errorf("expected android for Android UA, got %q", got)
	}
}

func TestExtractProbeTokenFromPathStrictQueryParsing(t *testing.T) {
	if got := extractProbeTokenFromPath("/?mc_probe=abc123def456#frag"); got != "abc123def456" {
		t.Errorf("expected abc123def456, got %q", got)
	}
	if got := extractProbeTokenFromPath("/?foo_mc_probe=bad"); got != "" {
		t.Errorf("expected empty for foo_mc_probe, got %q", got)
	}
}

func TestSummarizeLANClientsAndEmulatorDisambiguation(t *testing.T) {
	now := time.Unix(1700000100, 0)

	makeFlow := func(id, ip, scheme, host string, port int, path, ua string, tlsOK bool, ts time.Time) mitmwebFlowEntry {
		var f mitmwebFlowEntry
		f.ID = id
		f.Timestamp = float64(ts.Unix())
		f.ClientConn.Peername = []any{ip, float64(54321)}
		f.ClientConn.TLS = tlsOK
		f.ClientConn.TLSEstablished = tlsOK
		f.ClientConn.TimestampStart = float64(ts.Add(-10 * time.Minute).Unix()) // old keep-alive conn
		f.Request = &struct {
			Method         string     `json:"method"`
			Scheme         string     `json:"scheme"`
			Host           string     `json:"host"`
			Port           int        `json:"port"`
			Path           string     `json:"path"`
			Headers        [][]string `json:"headers"`
			TimestampStart float64    `json:"timestamp_start"`
			TimestampEnd   float64    `json:"timestamp_end"`
		}{
			Method:         "GET",
			Scheme:         scheme,
			Host:           host,
			Port:           port,
			Path:           path,
			Headers:        [][]string{{"User-Agent", ua}},
			TimestampStart: float64(ts.Unix()),
		}
		return f
	}

	flows := []mitmwebFlowEntry{
		makeFlow("f-desk", "127.0.0.1", "https", "api.example.com", 443, "/", "Mozilla/5.0 (Macintosh; Intel Mac OS X)", true, now.Add(-5*time.Second)),
		makeFlow("f-ios", "192.168.1.105", "https", "api.example.com", 443, "/?mc_probe=iosprobe4242", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X)", true, now.Add(-3*time.Second)),
		makeFlow("f-and", "127.0.0.1", "https", "api.example.com", 443, "/v1/items?mc_probe=andprobe9999", "Mozilla/5.0 (Linux; Android 15; Pixel 8) Chrome/131.0", true, now.Add(-2*time.Second)),
		makeFlow("f-local-setup", "127.0.0.1", "http", "127.0.0.1", 8897, "/api/status", "Mozilla/5.0 (Linux; Android 15; Pixel 8) Chrome/131.0", false, now.Add(-1*time.Second)),
	}

	events := []mitmwebEventEntry{
		{ID: 101, Level: "warn", Message: "192.168.1.120:60123: Client TLS handshake failed. The client does not trust the proxy's certificate for api.example.com"},
		{ID: 102, Level: "warn", Message: "192.168.1.105:60999: Client TLS handshake failed. The client does not trust the proxy's certificate for pinned.apple.com"},
		{ID: 103, Level: "warn", Message: "127.0.0.1:61000: Client TLS handshake failed. The client does not trust the proxy's certificate for example.com"},
	}

	// 1. When NO physical Android USB proxy is active (e.g., Android Emulator 10.0.2.2 traffic),
	// loopback Android traffic MUST NOT appear as a physical USB Android device!
	seen := map[string]time.Time{}
	clientsNoUSB, _, _, _ := summarizeLANClients(flows, events, now, seen, false, false)
	for _, cl := range clientsNoUSB {
		if cl.USBReverse {
			t.Errorf("emulator/loopback Android traffic leaked into Physical Devices when hasUSBAndroidProxy=false: %+v", cl)
		}
	}

	// 2. When host system proxy IS enabled alongside USB Android, loopback /events TLS errors
	// from host pinned-cert apps MUST NOT mark USB Android as https_untrusted.
	eventsOnlyLoopback := []mitmwebEventEntry{events[2]}
	clientsHostProxy, _, _, _ := summarizeLANClients(nil, eventsOnlyLoopback, now, map[string]time.Time{}, true, true)
	if len(clientsHostProxy) != 0 {
		t.Errorf("expected loopback /events TLS noise to be suppressed when hostProxyEnabled=true, got %+v", clientsHostProxy)
	}

	// 3. When a physical Android USB proxy IS active and host proxy is off, loopback Android
	// traffic (excluding local controller :8897 flows) + loopback TLS errors are tracked.
	seen2 := map[string]time.Time{
		events[0].idKey(): now.Add(-10 * time.Minute), // aged historical event must NOT remain recent
	}
	clientsUSB, probes, _, _ := summarizeLANClients(flows, events, now, seen2, true, false)
	byKey := map[string]LANClientStatus{}
	for _, cl := range clientsUSB {
		key := cl.IP
		if cl.USBReverse {
			key = "usb-android"
		}
		byKey[key] = cl
	}
	if ios := byKey["192.168.1.105"]; ios.State != "https_ok" || !ios.IsRecent(now) {
		t.Errorf("expected iOS client https_ok & recent (using request timestamp despite old conn), got %+v", ios)
	}
	if usb := byKey["usb-android"]; !usb.USBReverse || usb.PlatformHint != "android" || usb.FlowCount != 1 {
		t.Errorf("expected usb-android client with FlowCount=1 (excluding :8897 local flow), got %+v", usb)
	}
	if oldUntrusted := byKey["192.168.1.120"]; oldUntrusted.IsRecent(now) {
		t.Errorf("expected 10m-old TLS event to age out of recent window, got %+v", oldUntrusted)
	}
	if _, ok := probes["iosprobe4242"]; !ok {
		t.Errorf("missing iosprobe4242 probe observation")
	}
	if _, ok := probes["andprobe9999"]; !ok {
		t.Errorf("missing andprobe9999 probe observation")
	}
}

func TestParseDevicectlDevicesJSONSupportsXcode27SchemaAndExcludesSimulators(t *testing.T) {
	sample := `{
		"result": {
			"devices": [
				{
					"identifier": "CORE-IOS-1",
					"capabilities": [{"featureIdentifier": "com.apple.coredevice.feature.configurationprofiles"}],
					"deviceProperties": { "name": "Jay's iPhone", "osVersionNumber": "18.4" },
					"hardwareProperties": { "platform": "iOS", "reality": "physical", "udid": "00008130-AAA", "marketingName": "iPhone 16 Pro" },
					"connectionProperties": { "transportType": "wired", "tunnelState": "connected", "pairingState": "paired" }
				},
				{
					"identifier": "A1EE319A-B8D6-5126-A050-CB7A547E5ADF",
					"capabilities": [{"featureIdentifier": "com.apple.coredevice.feature.connectdevice"}],
					"properties": {
						"state": { "name": "jaysiphone16", "bootState": "booted" },
						"software": { "osVersionNumber": { "stringValue": "27.3" } },
						"hardware": { "osPlatform": "iOS", "productType": "iPhone17,3", "udid": "00008140-00062C2822F0801C" },
						"connection": { "transportType": "localNetwork", "state": "disconnected", "pairingState": "paired" }
					}
				},
				{
					"identifier": "SIM-XCODE-27",
					"properties": {
						"state": { "name": "iPhone 17", "bootState": "booted", "provider": "com.apple.CoreSimulator.SimulatorCoreDevicePlugin" },
						"hardware": { "osPlatform": "iOS", "fidelity": "simulated", "udid": "274B36B8-SIM" },
						"connection": { "transportType": "sameMachine", "state": "connected", "pairingState": "paired" }
					}
				},
				{
					"identifier": "OFFLINE-PHONE",
					"properties": {
						"state": { "name": "Old iPhone", "bootState": "shutdown" },
						"hardware": { "osPlatform": "iOS", "udid": "00008110-CCC" },
						"connection": { "transportType": "localNetwork", "state": "disconnected", "pairingState": "paired" }
					}
				}
			]
		}
	}`

	devs, err := parseDevicectlDevicesJSON([]byte(sample))
	if err != nil {
		t.Fatalf("parseDevicectlDevicesJSON: %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("expected 2 physical iOS devices (excluding simulator & shutdown), got %d: %+v", len(devs), devs)
	}
	if devs[0].Name != "Jay's iPhone" || !devs[0].SupportsProfileQuery || devs[0].DisplayName() != "Jay's iPhone (iOS 18.4 · USB)" {
		t.Errorf("unexpected first device: %+v", devs[0])
	}
	if devs[1].Name != "jaysiphone16" || devs[1].SupportsProfileQuery || devs[1].DisplayName() != "jaysiphone16 (iOS 27.3 · Wi-Fi)" {
		t.Errorf("unexpected second Xcode 27 device: %+v display=%q", devs[1], devs[1].DisplayName())
	}
}

func TestParseDevicectlProfilesJSON(t *testing.T) {
	withCert := `{"result":{"profiles":[{"displayName":"mitmproxy","payloadType":"com.apple.security.root"}]}}`
	installed, name, err := parseDevicectlProfilesJSON([]byte(withCert))
	if err != nil || !installed || name != "mitmproxy" {
		t.Fatalf("expected mitmproxy installed, got installed=%v name=%q err=%v", installed, name, err)
	}

	wifiOnly := `{"result":{"profiles":[{"displayName":"mitmproxy office Wi-Fi","payloadType":"com.apple.wifi.managed"}]}}`
	installed, _, err = parseDevicectlProfilesJSON([]byte(wifiOnly))
	if err != nil || installed {
		t.Fatalf("wifi payload mentioning mitmproxy must not false-positive as CA profile, got installed=%v err=%v", installed, err)
	}

	withError := `{"error":{"code":1001},"result":{}}`
	if _, _, err := parseDevicectlProfilesJSON([]byte(withError)); err == nil {
		t.Errorf("expected error when devicectl JSON includes error object alongside empty result")
	}
}

func TestParsePhysicalAndroidStateReverseAndSerialValidation(t *testing.T) {
	raw := "PROXY=127.0.0.1:8899\nREL=15\nSDK=35\nWIFI_IP=192.168.1.142/24\n"
	rel, sdk, pval, wip, pen := parsePhysicalAndroidStateOutput(raw)
	if rel != "15" || sdk != "35" || !pen || pval != "127.0.0.1:8899" || wip != "192.168.1.142" {
		t.Fatalf("unexpected parsed Android state: rel=%q sdk=%q pen=%v pval=%q wip=%q", rel, sdk, pen, pval, wip)
	}

	revOut := "UsbFfs tcp:8899 tcp:8899\nUsbFfs tcp:8081 tcp:9090\n"
	if !parseAdbReverseListOutput(revOut, "8899") {
		t.Errorf("expected tcp:8899 reverse to match")
	}
	if exists, target := parseAdbReverseMapping(revOut, "8081"); !exists || target != "tcp:9090" {
		t.Errorf("expected conflict detection for 8081 -> tcp:9090, got exists=%v target=%q", exists, target)
	}

	if isValidAdbSerial("-e") || isValidAdbSerial("abc\n123") || isValidAdbSerial("") {
		t.Errorf("invalid serials must be rejected")
	}
	if !isValidAdbSerial("R3CW1234ABC") || !isValidAdbSerial("192.168.1.50:5555") {
		t.Errorf("valid serials must be accepted")
	}

	staleDev := PhysicalAndroidDevice{
		Serial:           "R3CW1234ABC",
		State:            "device",
		ProxyEnabled:     true,
		ProxyValue:       "127.0.0.1:" + proxyPort,
		USBReverseActive: false,
	}
	if !staleDev.IsStaleUSBProxy() || staleDev.IsUSBProxyConfigured() {
		t.Errorf("expected IsStaleUSBProxy()=true when 127.0.0.1:%s set without adb reverse", proxyPort)
	}
	if !strings.Contains(staleDev.ProxySummary(""), "Stuck") {
		t.Errorf("expected recovery warning in ProxySummary for stale USB proxy, got %q", staleDev.ProxySummary(""))
	}

	// Verify Android cellular/VPN default route NEVER pollutes WiFiIP, and disabled Wi-Fi clears WiFiIP.
	cellRaw := "PROXY=:0\nREL=15\nSDK=35\nWIFI_STATE=disabled\nWIFI_IP=192.168.1.99/24\nROUTE_IFACE=rmnet_data0\nROUTE_IP=10.88.14.2\n"
	cellSt := parsePhysicalAndroidStateDetails(cellRaw)
	if cellSt.WiFiState != "disabled" || cellSt.WiFiIP != "" {
		t.Errorf("disabled Wi-Fi + cellular route must not set WiFiIP: got %+v", cellSt)
	}
	vpnRaw := "PROXY=:0\nREL=15\nSDK=35\nWIFI_STATE=disconnected\nWIFI_IP=\nROUTE_IFACE=tun0\nROUTE_IP=100.64.0.9\n"
	vpnSt := parsePhysicalAndroidStateDetails(vpnRaw)
	if vpnSt.WiFiState != "disconnected" || vpnSt.WiFiIP != "" {
		t.Errorf("VPN default route must not set WiFiIP: got %+v", vpnSt)
	}
	wlanRouteRaw := "PROXY=:0\nREL=15\nSDK=35\nWIFI_STATE=connected\nWIFI_IP=\nROUTE_IFACE=wlan1\nROUTE_IP=192.168.1.88\n"
	wlanSt := parsePhysicalAndroidStateDetails(wlanRouteRaw)
	if wlanSt.WiFiState != "connected" || wlanSt.WiFiIP != "192.168.1.88" {
		t.Errorf("expected wlan1 default route to populate WiFiIP: got %+v", wlanSt)
	}

	// Verify wired vs wireless ADB transport classification and CIDR subnet helper.
	adbOut := "List of devices attached\nR3CW1234ABC            device usb:1-1 product:panther model:Pixel_7 transport_id:1\n192.168.1.55:5555      device product:husky model:Pixel_8 transport_id:2\n"
	disc := parseAdbDevicesOutput(adbOut)
	if len(disc.PhysicalDevices) != 2 || disc.PhysicalDevices[0].Transport != "usb" || disc.PhysicalDevices[1].Transport != "wifi" {
		t.Errorf("unexpected ADB transport classification: %+v", disc.PhysicalDevices)
	}
	if !isIPInCIDR("192.168.1.30", "192.168.1.0/24") || isIPInCIDR("192.168.2.30", "192.168.1.0/24") || !isIPInCIDR("10.0.1.5", "10.0.0.0/23") {
		t.Errorf("isIPInCIDR failed CIDR containment checks")
	}
}

func TestPureGoQRCodeFormatInfoPenaltyAndMultiBlockVersions(t *testing.T) {
	if got := qrFormatInfoM(0); got != 0x5412 {
		t.Errorf("qrFormatInfoM(0) = 0x%04x, want 0x5412", got)
	}
	if got := qrFormatInfoM(1); got != 0x5125 {
		t.Errorf("qrFormatInfoM(1) = 0x%04x, want 0x5125", got)
	}

	// Verify Version 3 (1 block), Version 4 (2 blocks), Version 6 (4 blocks).
	for _, tc := range []struct {
		payload  string
		wantSize int
	}{
		{"http://192.168.1.42:8897/setup?p=ios", 29},
		{"http://192.168.1.42:8897/setup?p=android&extra=1234567890", 33},
		{strings.Repeat("x", 95), 41},
	} {
		mat, err := encodeQRMatrix(tc.payload)
		if err != nil {
			t.Fatalf("encodeQRMatrix(len=%d): %v", len(tc.payload), err)
		}
		if len(mat) != tc.wantSize {
			t.Errorf("payload len %d: got size %d, want %d", len(tc.payload), len(mat), tc.wantSize)
		}
		if !mat[0][0] || !mat[3][3] || mat[1][1] || !mat[len(mat)-8][8] {
			t.Errorf("finder or dark module check failed for size %d", tc.wantSize)
		}
	}

	svg, err := renderQRSVG("http://192.168.1.42:8897/setup?p=ios")
	if err != nil {
		t.Fatalf("renderQRSVG: %v", err)
	}
	// Merged horizontal runs should emit h7 (finder top edge) rather than only h1.
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, "h7v1h-7z") {
		t.Errorf("expected merged horizontal SVG runs with finder h7v1h-7z")
	}
	if _, err := encodeQRMatrix(strings.Repeat("a", 200)); err == nil {
		t.Errorf("expected error for oversized QR payload")
	}
}

func makeTestCAPEMBundle(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "mitmproxy"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	bundle := append(append([]byte{}, keyPEM...), certPEM...)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return bundle, certPEM, pool
}

func TestEphemeralProbeTLSCertValidatesUnderCAAndRejectsMismatchedKey(t *testing.T) {
	bundle, certPEM, caPool := makeTestCAPEMBundle(t)

	// Mismatched key + cert must be rejected.
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(otherKey)})
	if _, _, err := parseCAKeyPairPEM(append(otherKeyPEM, certPEM...)); err == nil {
		t.Fatalf("expected parseCAKeyPairPEM to reject mismatched key & cert")
	}

	caCert, caKey, err := parseCAKeyPairPEM(bundle)
	if err != nil {
		t.Fatalf("parseCAKeyPairPEM: %v", err)
	}
	leaf, err := buildEphemeralProbeTLSCert(caCert, caKey, "192.168.1.42")
	if err != nil {
		t.Fatalf("buildEphemeralProbeTLSCert: %v", err)
	}
	if leaf.Leaf.NotAfter.Sub(leaf.Leaf.NotBefore) > 398*24*time.Hour {
		t.Errorf("leaf cert validity exceeds Apple HT210176 398-day max")
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
		Roots:     caPool,
		DNSName:   "192.168.1.42",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf cert failed verification for LAN IP: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	defer srv.Close()

	trustedClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool}}}
	resp, err := trustedClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("trusted client TLS handshake failed: %v", err)
	}
	resp.Body.Close()

	untrustedClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
	if _, err := untrustedClient.Get(srv.URL); err == nil {
		t.Fatalf("expected untrusted client TLS handshake to fail")
	}
}

func TestMobileSetupServerSecurityTemplateQuotingAndVerification(t *testing.T) {
	withTempDiagLog(t)
	reg := newPhysicalDeviceRegistry()
	srv := &mobileSetupServer{
		desktopToken: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		csrfToken:    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		httpPort:     8897,
		tlsPort:      8896,
		registry:     reg,
	}

	// 1. Proxied LAN client arriving as 127.0.0.1 WITHOUT desktop cookie must be redirected to /setup.
	reqProxied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/", nil)
	reqProxied.RemoteAddr = "127.0.0.1:50001"
	recProxied := httptest.NewRecorder()
	srv.handleDesktopPage(recProxied, reqProxied)
	if recProxied.Code != http.StatusFound || recProxied.Header().Get("Location") != "/setup" {
		t.Errorf("unauthenticated loopback / must redirect to /setup (prevents LAN-proxied takeover), got %d loc=%q", recProxied.Code, recProxied.Header().Get("Location"))
	}

	// 2. DNS-rebinding Host header must be rejected even with desktop cookie + CSRF.
	reqRebind := httptest.NewRequest(http.MethodPost, "http://evil.tld:8897/api/host/enable-lan", nil)
	reqRebind.RemoteAddr = "127.0.0.1:50002"
	reqRebind.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	reqRebind.Header.Set("X-MC-Token", srv.csrfToken)
	recRebind := httptest.NewRecorder()
	srv.handleHostEnableLAN(recRebind, reqRebind)
	if recRebind.Code != http.StatusForbidden {
		t.Errorf("DNS-rebound Host header must be 403, got %d", recRebind.Code)
	}

	// 3. Authorized desktop page renders valid JS string literals (NO double-quoting bug!).
	reqDesk := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/?platform=android&device=android:PIXEL1", nil)
	reqDesk.RemoteAddr = "127.0.0.1:50003"
	reqDesk.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	recDesk := httptest.NewRecorder()
	srv.handleDesktopPage(recDesk, reqDesk)
	if recDesk.Code != http.StatusOK {
		t.Fatalf("authorized desktop page returned %d", recDesk.Code)
	}
	deskBody := recDesk.Body.String()
	wantCSRF := `const CSRF = "` + srv.csrfToken + `";`
	if !strings.Contains(deskBody, wantCSRF) {
		t.Errorf("desktop template did not render clean JS CSRF literal %s", wantCSRF)
	}
	if !strings.Contains(deskBody, `let currentPlatform = "android";`) || !strings.Contains(deskBody, `let selectedDeviceID = "android:PIXEL1";`) {
		t.Errorf("desktop template did not render clean platform/device literals")
	}
	if strings.Contains(deskBody, `\"`) && strings.Contains(deskBody, `const CSRF = "\"`) {
		t.Errorf("desktop template suffered html/template double-quoting bug")
	}

	// 4. Phone visits /setup -> valid JS literals (no double-quoting), then /api/tls-check with fresh nonce.
	reqSetup := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/setup?p=ios", nil)
	reqSetup.RemoteAddr = "192.168.1.105:50010"
	recSetup := httptest.NewRecorder()
	srv.handleMobilePage(recSetup, reqSetup)
	if recSetup.Code != http.StatusOK {
		t.Fatalf("/setup returned %d", recSetup.Code)
	}
	mobBody := recSetup.Body.String()
	if !strings.Contains(mobBody, `let plat = "ios";`) || !strings.Contains(mobBody, `const TLS_PORT = "8896";`) {
		t.Errorf("mobile template did not render clean JS literals")
	}

	// Extract assigned iOS SID from registry.
	reg.mu.RLock()
	sid := reg.latestSIDByPlatform["ios"]
	reg.mu.RUnlock()
	if !isValidSessionID(sid) {
		t.Fatalf("expected valid hex SID, got %q", sid)
	}

	// Another remote LAN client without SID MUST NOT receive phone1's session/IP/TLS details.
	reqOther := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/status", nil)
	reqOther.RemoteAddr = "192.168.1.200:50020"
	recOther := httptest.NewRecorder()
	srv.handleStatusJSON(recOther, reqOther)
	var otherSt setupStatusResponse
	_ = json.Unmarshal(recOther.Body.Bytes(), &otherSt)
	if otherSt.Verification.SID != "" || otherSt.Verification.ClientIP != "" || otherSt.WebUIURL != "" {
		t.Errorf("remote /api/status without SID leaked session/desktop info: %+v", otherSt)
	}

	// Original iPhone hits /api/tls-check with fresh nonce -> /api/status confirms lan_ok & ca_trusted.
	nonce := "abcdef0123456789"
	reqTLS := httptest.NewRequest(http.MethodGet, "/api/tls-check?sid="+sid+"&nonce="+nonce, nil)
	reqTLS.RemoteAddr = "192.168.1.105:50011"
	recTLS := httptest.NewRecorder()
	srv.handleTLSProbeCheck(recTLS, reqTLS)
	if recTLS.Code != http.StatusOK || recTLS.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("unexpected /api/tls-check response: %d", recTLS.Code)
	}

	reqSt := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/status?sid="+sid+"&nonce="+nonce, nil)
	reqSt.RemoteAddr = "192.168.1.105:50012"
	recSt := httptest.NewRecorder()
	srv.handleStatusJSON(recSt, reqSt)
	var st setupStatusResponse
	_ = json.Unmarshal(recSt.Body.Bytes(), &st)
	if !st.Verification.LANOK || !st.Verification.CATrusted {
		t.Errorf("expected lan_ok & ca_trusted for owning phone, got %+v", st.Verification)
	}

	// 5. Authorized desktop polling Android tab MUST NOT show the iPhone's green checks!
	reqDeskAndroid := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/api/status?platform=android", nil)
	reqDeskAndroid.RemoteAddr = "127.0.0.1:50015"
	reqDeskAndroid.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	recDeskAndroid := httptest.NewRecorder()
	srv.handleStatusJSON(recDeskAndroid, reqDeskAndroid)
	var deskAndroidSt setupStatusResponse
	_ = json.Unmarshal(recDeskAndroid.Body.Bytes(), &deskAndroidSt)
	if deskAndroidSt.Verification.LANOK || deskAndroidSt.Verification.CATrusted || deskAndroidSt.Verification.ProxyOK {
		t.Errorf("Android desktop tab leaked iOS verification state! got %+v", deskAndroidSt.Verification)
	}
	if deskAndroidSt.Verification.Platform != "android" {
		t.Errorf("expected android platform scope, got %q", deskAndroidSt.Verification.Platform)
	}
	if !deskAndroidSt.DesktopAuthorized {
		t.Errorf("expected desktop_authorized=true for authorized desktop poll")
	}
	if otherSt.DesktopAuthorized {
		t.Errorf("expected desktop_authorized=false for unauthenticated LAN caller")
	}
	if !deskAndroidSt.VerificationByPlatform["ios"].CATrusted || deskAndroidSt.VerificationByPlatform["android"].CATrusted {
		t.Errorf("expected VerificationByPlatform to keep ios trusted & android untrusted, got %+v", deskAndroidSt.VerificationByPlatform)
	}

	// Authorized desktop polling iOS tab DOES see the iPhone's verified LAN + CA trust.
	reqDeskIOS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/api/status?platform=ios", nil)
	reqDeskIOS.RemoteAddr = "127.0.0.1:50016"
	reqDeskIOS.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	recDeskIOS := httptest.NewRecorder()
	srv.handleStatusJSON(recDeskIOS, reqDeskIOS)
	var deskIOSSt setupStatusResponse
	_ = json.Unmarshal(recDeskIOS.Body.Bytes(), &deskIOSSt)
	if !deskIOSSt.Verification.LANOK || !deskIOSSt.Verification.CATrusted || deskIOSSt.Verification.ClientIP != "192.168.1.105" {
		t.Errorf("expected iOS desktop tab to show verified iPhone 192.168.1.105, got %+v", deskIOSSt.Verification)
	}

	// 6. Scanning Android QR on an iPhone MUST keep session registered as iOS (never pollute Android registry)
	//    and render DETECTED_OS="ios" alongside plat="android" so the mobile webpage shows platform-specific status & mismatch guard.
	reg.UpdateIOSDevices([]PhysicalIOSDevice{{
		Identifier:         "IOS-MOBILE-1",
		Name:               "jaysiphone16",
		Platform:           "iOS",
		OSVersion:          "27.3",
		Transport:          "wired",
		Connected:          true,
		CAProfileChecked:   true,
		CAProfileInstalled: true,
	}}, true, "")
	reqWrongQR := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/setup?p=android", nil)
	reqWrongQR.RemoteAddr = "192.168.1.105:50018"
	reqWrongQR.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X)")
	recWrongQR := httptest.NewRecorder()
	srv.handleMobilePage(recWrongQR, reqWrongQR)
	if recWrongQR.Code != http.StatusOK {
		t.Fatalf("/setup?p=android returned %d", recWrongQR.Code)
	}
	wrongBody := recWrongQR.Body.String()
	if !strings.Contains(wrongBody, `const DETECTED_OS = "ios";`) || !strings.Contains(wrongBody, `let plat = "android";`) {
		t.Errorf("expected mobile page to embed DETECTED_OS=ios and plat=android for mismatch guard")
	}
	// Android registry must STILL have 0 Android devices!
	for _, dev := range reg.Snapshot(time.Now()).Devices {
		if dev.Platform == "android" {
			t.Errorf("iPhone scanning Android QR must NOT register an Android device: %+v", dev)
		}
	}
	// Mobile /api/status for a LAN iPhone session must NOT leak USB devicectl hardware details
	// (device name, OS version, CA profile status) or desktop secrets to unverified LAN clients.
	reqMobIOS := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/status?sid="+sid+"&nonce="+nonce, nil)
	reqMobIOS.RemoteAddr = "192.168.1.105:50019"
	reqMobIOS.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X)")
	recMobIOS := httptest.NewRecorder()
	srv.handleStatusJSON(recMobIOS, reqMobIOS)
	var mobIOSSt setupStatusResponse
	_ = json.Unmarshal(recMobIOS.Body.Bytes(), &mobIOSSt)
	if mobIOSSt.MobileDevice == nil || mobIOSSt.MobileDevice.Platform != "ios" || mobIOSSt.MobileDevice.IOSCAProfileInstalled || mobIOSSt.MobileDevice.DeviceName != "" || mobIOSSt.WebUIURL != "" {
		t.Errorf("expected iOS mobile_device without leaking USB hardware metadata or desktop secrets, got %+v", mobIOSSt.MobileDevice)
	}

	// 7. Android session receives Android-specific mobile_device status ONLY when WiFiIP matches exact client IP,
	//    preserving wired USB vs wireless ADB transport without leaking iOS/desktop data.
	reg.UpdateAndroidDevices([]PhysicalAndroidDevice{{
		Serial:           "PIXEL-MOBILE-1",
		State:            "device",
		Model:            "Pixel_9",
		Transport:        "usb",
		AndroidVersion:   "15",
		WiFiIP:           "192.168.1.120",
		ProxyEnabled:     true,
		ProxyValue:       "127.0.0.1:" + proxyPort,
		USBReverseActive: true,
	}, {
		Serial:         "192.168.1.121:5555",
		State:          "device",
		Model:          "Pixel_Wireless",
		Transport:      "wifi",
		AndroidVersion: "16",
		WiFiIP:         "192.168.1.121",
	}}, true, "")
	andSess, err := reg.TouchSetupSession("", "192.168.1.120", "android", time.Now())
	if err != nil {
		t.Fatalf("TouchSetupSession android: %v", err)
	}
	reqMobAnd := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/status?sid="+andSess.SID, nil)
	reqMobAnd.RemoteAddr = "192.168.1.120:50020"
	reqMobAnd.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36")
	recMobAnd := httptest.NewRecorder()
	srv.handleStatusJSON(recMobAnd, reqMobAnd)
	var mobAndSt setupStatusResponse
	_ = json.Unmarshal(recMobAnd.Body.Bytes(), &mobAndSt)
	if mobAndSt.MobileDevice == nil || mobAndSt.MobileDevice.Platform != "android" || mobAndSt.MobileDevice.DeviceName != "Pixel_9" || mobAndSt.MobileDevice.Transport != "usb" || !mobAndSt.MobileDevice.AndroidUSBConnected || !mobAndSt.MobileDevice.AndroidUSBReverse || !mobAndSt.MobileDevice.AndroidProxyEnabled || mobAndSt.MobileDevice.IOSCAProfileInstalled || mobAndSt.WebUIURL != "" {
		t.Errorf("expected wired Android mobile_device status without iOS/desktop leaks, got %+v", mobAndSt.MobileDevice)
	}
	andWifiSess, err := reg.TouchSetupSession("", "192.168.1.121", "android", time.Now())
	if err != nil {
		t.Fatalf("TouchSetupSession wireless android: %v", err)
	}
	reqMobAndWifi := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/status?sid="+andWifiSess.SID, nil)
	reqMobAndWifi.RemoteAddr = "192.168.1.121:50021"
	reqMobAndWifi.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 16; Pixel) Chrome/131.0 Mobile Safari/537.36")
	recMobAndWifi := httptest.NewRecorder()
	srv.handleStatusJSON(recMobAndWifi, reqMobAndWifi)
	var mobAndWifiSt setupStatusResponse
	_ = json.Unmarshal(recMobAndWifi.Body.Bytes(), &mobAndWifiSt)
	if mobAndWifiSt.MobileDevice == nil || mobAndWifiSt.MobileDevice.Transport != "wifi" || mobAndWifiSt.MobileDevice.AndroidUSBConnected {
		t.Errorf("expected wireless ADB Android to report transport=wifi and AndroidUSBConnected=false, got %+v", mobAndWifiSt.MobileDevice)
	}

	// 8. Missing/loopback LAN IP must return empty MobileURL (never a broken 127.0.0.1 QR),
	//    /api/health must be stateless, and /api/host/self-check must require authorized desktop session.
	if got := srv.MobileURL("", "ios"); got != "" {
		t.Errorf("MobileURL with empty lanIP must be empty, got %q", got)
	}
	if got := srv.MobileURL("127.0.0.1", "ios"); got != "" {
		t.Errorf("MobileURL with loopback lanIP must be empty, got %q", got)
	}
	reqHealth := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/health", nil)
	recHealth := httptest.NewRecorder()
	srv.handleHealth(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK || !strings.Contains(recHealth.Body.String(), `"mitmproxy-controller"`) {
		t.Errorf("/api/health unexpected response: code=%d body=%s", recHealth.Code, recHealth.Body.String())
	}
	reqSelfUnauth := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/api/host/self-check", nil)
	reqSelfUnauth.RemoteAddr = "192.168.1.105:50021"
	recSelfUnauth := httptest.NewRecorder()
	srv.handleHostSelfCheck(recSelfUnauth, reqSelfUnauth)
	if recSelfUnauth.Code != http.StatusForbidden {
		t.Errorf("/api/host/self-check from LAN client expected 403, got %d", recSelfUnauth.Code)
	}
	reqSelfAuth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/api/host/self-check", nil)
	reqSelfAuth.RemoteAddr = "127.0.0.1:50022"
	reqSelfAuth.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	recSelfAuth := httptest.NewRecorder()
	srv.handleHostSelfCheck(recSelfAuth, reqSelfAuth)
	if recSelfAuth.Code != http.StatusOK || !strings.Contains(recSelfAuth.Body.String(), `"setup_listening"`) || !strings.Contains(recSelfAuth.Body.String(), `"firewall_state"`) {
		t.Errorf("/api/host/self-check from authorized desktop expected 200 with firewall_state, got %d: %s", recSelfAuth.Code, recSelfAuth.Body.String())
	}

	// 9. Per-attempt QR correlation (&a=<token>), LAN picker authorization, and LocalAddr validation.
	attempt := "8d4f20c1"
	if got := srv.MobileURLWithAttempt("192.168.1.42", "ios", attempt); !strings.Contains(got, "a="+attempt) || !strings.Contains(got, "p=ios") {
		t.Errorf("MobileURLWithAttempt missing attempt token: %q", got)
	}
	reqAttempt := httptest.NewRequest(http.MethodGet, "http://192.168.1.42:8897/setup?p=ios&a="+attempt, nil)
	reqAttempt.RemoteAddr = "192.168.1.105:50023"
	reqAttempt.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X)")
	recAttempt := httptest.NewRecorder()
	srv.handleMobilePage(recAttempt, reqAttempt)
	if recAttempt.Code != http.StatusOK || !strings.Contains(recAttempt.Body.String(), `const ATTEMPT_ID = "8d4f20c1";`) {
		t.Errorf("expected /setup to embed ATTEMPT_ID, code=%d", recAttempt.Code)
	}

	reqDeskMatch := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/api/status?platform=ios&attempt="+attempt, nil)
	reqDeskMatch.RemoteAddr = "127.0.0.1:50024"
	reqDeskMatch.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	recDeskMatch := httptest.NewRecorder()
	srv.handleStatusJSON(recDeskMatch, reqDeskMatch)
	var stMatch setupStatusResponse
	_ = json.Unmarshal(recDeskMatch.Body.Bytes(), &stMatch)
	if !stMatch.Verification.AttemptMatched || !stMatch.Verification.SetupPageReached {
		t.Errorf("expected AttemptMatched=true for matching QR attempt, got %+v", stMatch.Verification)
	}

	reqDeskOther := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8897/api/status?platform=ios&attempt=9999aaaa", nil)
	reqDeskOther.RemoteAddr = "127.0.0.1:50025"
	reqDeskOther.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	recDeskOther := httptest.NewRecorder()
	srv.handleStatusJSON(recDeskOther, reqDeskOther)
	var stOther setupStatusResponse
	_ = json.Unmarshal(recDeskOther.Body.Bytes(), &stOther)
	if stOther.Verification.AttemptMatched {
		t.Errorf("expected AttemptMatched=false for fresh unvisited QR attempt, got %+v", stOther.Verification)
	}

	// /api/host/select-lan requires CSRF/desktop auth, rejects bogus IPs, and accepts empty Auto reset.
	reqSelBadAuth := httptest.NewRequest(http.MethodPost, "http://192.168.1.42:8897/api/host/select-lan?ip=", nil)
	reqSelBadAuth.RemoteAddr = "192.168.1.105:50026"
	recSelBadAuth := httptest.NewRecorder()
	srv.handleHostSelectLAN(recSelBadAuth, reqSelBadAuth)
	if recSelBadAuth.Code != http.StatusForbidden {
		t.Errorf("select-lan from LAN expected 403, got %d", recSelBadAuth.Code)
	}
	reqSelBogus := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8897/api/host/select-lan?ip=203.0.113.99", nil)
	reqSelBogus.RemoteAddr = "127.0.0.1:50027"
	reqSelBogus.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	reqSelBogus.Header.Set("X-MC-Token", srv.csrfToken)
	recSelBogus := httptest.NewRecorder()
	srv.handleHostSelectLAN(recSelBogus, reqSelBogus)
	if recSelBogus.Code != http.StatusBadRequest {
		t.Errorf("select-lan with non-local IP expected 400, got %d", recSelBogus.Code)
	}
	reqSelAuto := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8897/api/host/select-lan?ip=", nil)
	reqSelAuto.RemoteAddr = "127.0.0.1:50028"
	reqSelAuto.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	reqSelAuto.Header.Set("X-MC-Token", srv.csrfToken)
	recSelAuto := httptest.NewRecorder()
	srv.handleHostSelectLAN(recSelAuto, reqSelAuto)
	if recSelAuto.Code != http.StatusOK {
		t.Errorf("select-lan Auto reset expected 200, got %d: %s", recSelAuto.Code, recSelAuto.Body.String())
	}

	// resolveRequestLocalLANIP ignores loopback and unknown IPs.
	reqLoop := httptest.NewRequest(http.MethodGet, "http://evil.example/setup", nil)
	reqLoop = reqLoop.WithContext(context.WithValue(reqLoop.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8897}))
	if got := resolveRequestLocalLANIP(reqLoop); got != "" {
		t.Errorf("resolveRequestLocalLANIP must ignore loopback, got %q", got)
	}
	reqFake := httptest.NewRequest(http.MethodGet, "http://evil.example/setup", nil)
	reqFake = reqFake.WithContext(context.WithValue(reqFake.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("203.0.113.77"), Port: 8897}))
	if got := resolveRequestLocalLANIP(reqFake); got != "" {
		t.Errorf("resolveRequestLocalLANIP must ignore non-host IPs, got %q", got)
	}

	// 10. Open Setup on Phone endpoints enforce CSRF/localhost auth, validate device IDs, and reject unsafe URLs.
	if !isSafeLocalSetupURL("http://192.168.1.4:8897/setup?a=8d4f20c1&p=android") {
		t.Errorf("expected valid local setup URL to pass isSafeLocalSetupURL")
	}
	for _, bad := range []string{"https://evil.example/setup", "http://192.168.1.4:8897/setup';id", "http://192.168.1.4:8897/other", "http://192.168.1.4:8897/setup?x=$(id)"} {
		if isSafeLocalSetupURL(bad) {
			t.Errorf("unsafe setup URL must be rejected: %q", bad)
		}
	}
	reqOpenUnauth := httptest.NewRequest(http.MethodPost, "http://192.168.1.42:8897/api/ios/open-setup?id=IOS-1", nil)
	reqOpenUnauth.RemoteAddr = "192.168.1.105:50029"
	recOpenUnauth := httptest.NewRecorder()
	srv.handleIOSOpenSetup(recOpenUnauth, reqOpenUnauth)
	if recOpenUnauth.Code != http.StatusForbidden {
		t.Errorf("/api/ios/open-setup from LAN expected 403, got %d", recOpenUnauth.Code)
	}
	reqOpenUnknownIOS := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8897/api/ios/open-setup?id=NO-SUCH-IOS", nil)
	reqOpenUnknownIOS.RemoteAddr = "127.0.0.1:50030"
	reqOpenUnknownIOS.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	reqOpenUnknownIOS.Header.Set("X-MC-Token", srv.csrfToken)
	recOpenUnknownIOS := httptest.NewRecorder()
	srv.handleIOSOpenSetup(recOpenUnknownIOS, reqOpenUnknownIOS)
	if recOpenUnknownIOS.Code != http.StatusBadRequest {
		t.Errorf("/api/ios/open-setup with unknown iOS ID expected 400, got %d", recOpenUnknownIOS.Code)
	}
	reqOpenUnknownAnd := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8897/api/android/open-setup?serial=NO-SUCH-AND", nil)
	reqOpenUnknownAnd.RemoteAddr = "127.0.0.1:50031"
	reqOpenUnknownAnd.AddCookie(&http.Cookie{Name: desktopCookieName, Value: srv.desktopToken})
	reqOpenUnknownAnd.Header.Set("X-MC-Token", srv.csrfToken)
	recOpenUnknownAnd := httptest.NewRecorder()
	srv.handleAndroidOpenSetup(recOpenUnknownAnd, reqOpenUnknownAnd)
	if recOpenUnknownAnd.Code != http.StatusBadRequest {
		t.Errorf("/api/android/open-setup with unknown Android serial expected 400, got %d", recOpenUnknownAnd.Code)
	}
}

func TestPhysicalDeviceRegistryPlatformIsolationAndCorrelation(t *testing.T) {
	now := time.Unix(1700000500, 0)
	reg := newPhysicalDeviceRegistry()

	// Seed 1 USB iPhone (jaysiphone16) + hairpinned iOS setup session + live HTTPS traffic from 192.168.1.30.
	reg.UpdateIOSDevices([]PhysicalIOSDevice{{
		Identifier:         "CORE-IOS-16",
		UDID:               "00008140-00062C2822F0801C",
		Name:               "jaysiphone16",
		Platform:           "iOS",
		OSVersion:          "27.3",
		Transport:          "wired",
		Connected:          true,
		CAProfileChecked:   true,
		CAProfileInstalled: true,
	}}, true, "")

	hairpinSess, err := reg.TouchSetupSession("", "127.0.0.1", "ios", now)
	if err != nil {
		t.Fatalf("TouchSetupSession hairpin: %v", err)
	}
	if hairpinSess.ClientIP != "" {
		t.Fatalf("hairpinned request from host IP must not pollute ClientIP, got %q", hairpinSess.ClientIP)
	}

	reg.UpdateTelemetry(MobileTelemetrySnapshot{
		UpdatedAt: now,
		Available: true,
		Clients: []LANClientStatus{{
			IP:             "192.168.1.30",
			PlatformHint:   "ios",
			LastSeen:       now,
			LastHTTPSOK:    now,
			FlowCount:      142,
			HTTPSFlowCount: 142,
			State:          "https_ok",
		}},
		ProbeTokens: map[string]ProbeObservation{
			"aabbccddeeff0011": {Token: "aabbccddeeff0011", ClientIP: "192.168.1.30", Observed: now, HTTPS: false},
		},
		SessionProbes: map[string]ProbeObservation{
			hairpinSess.SID: {Token: "aabbccddeeff0011", ClientIP: "192.168.1.30", Observed: now, HTTPS: false},
		},
		SessionClientIPs: map[string]string{
			hairpinSess.SID: "192.168.1.30",
		},
	})

	snap := reg.Snapshot(now)

	// 1. USB iPhone + hairpinned session + 192.168.1.30 traffic MUST reconcile into ONE ManagedDevice.
	if len(snap.Devices) != 1 {
		t.Fatalf("expected 1 unified ManagedDevice for jaysiphone16, got %d: %+v", len(snap.Devices), snap.Devices)
	}
	iosDev := snap.FindDeviceByIOSID("CORE-IOS-16")
	if iosDev == nil || iosDev.IP != "192.168.1.30" || iosDev.Traffic == nil {
		t.Fatalf("expected reconciled iOS device with IP 192.168.1.30 & traffic, got %+v", iosDev)
	}

	// 2. iOS tab shows all 3 checks green (and SetupPageReached=true, SetupPageLive=true); Android tab shows cleanly unverified!
	verIOS := snap.VerificationForDesktop("ios", "")
	if verIOS.DeviceID != "ios:CORE-IOS-16" || verIOS.ClientIP != "192.168.1.30" || !verIOS.SetupPageReached || !verIOS.SetupPageLive || !verIOS.LANOK || !verIOS.CATrusted || !verIOS.ProxyOK || !verIOS.ProxyHTTPSOK {
		t.Errorf("expected iOS desktop verification all green with SetupPageLive=true, got %+v", verIOS)
	}
	// After 45s without a fresh ping, SetupPageLive MUST drop to false so desktop never shows a stale "live" badge when phone Wi-Fi turns off.
	snapLater := reg.Snapshot(now.Add(45 * time.Second))
	if vLater := snapLater.VerificationForDesktop("ios", ""); !vLater.SetupPageReached || vLater.SetupPageLive {
		t.Errorf("expected SetupPageLive=false after 45s without ping, got %+v", vLater)
	}
	verAndroid := snap.VerificationForDesktop("android", "")
	if verAndroid.LANOK || verAndroid.CATrusted || verAndroid.ProxyOK || verAndroid.DeviceID != "" {
		t.Errorf("Android desktop tab MUST remain unverified when no Android device is connected, got %+v", verAndroid)
	}

	// 3. Phone fresh nonce check resolves 192.168.1.30 + ProxyOK + CATrusted; missing nonce immediately reports ProxyOK=false
	//    and invalidates desktop ProxyOK even while aged flows remain in mitmweb!
	verPhoneOK := reg.EvaluateMobileSession(snap, hairpinSess, "aabbccddeeff0011", false)
	if verPhoneOK.ClientIP != "192.168.1.30" || !verPhoneOK.ProxyOK || !verPhoneOK.CATrusted || !verPhoneOK.ProxyHTTPSOK {
		t.Errorf("hairpinned phone fresh-nonce check expected all green, got %+v", verPhoneOK)
	}
	verPhoneOff := reg.EvaluateMobileSession(snap, hairpinSess, "ffffffff11112222", false)
	if verPhoneOff.ProxyOK {
		t.Errorf("fresh nonce without matching probe token must NOT mark ProxyOK from aged flows: %+v", verPhoneOff)
	}
	reg.RecordSessionCheckResult(hairpinSess.SID, "ffffffff11112222", verPhoneOff, now.Add(2*time.Second))
	snapAfterOff := reg.Snapshot(now.Add(3 * time.Second))
	if vOff := snapAfterOff.VerificationForDesktop("ios", ""); vOff.ProxyOK {
		t.Errorf("desktop ProxyOK should clear immediately after fresh proxy-off check, got %+v", vOff)
	}

	// 4. Adding a physical Android phone keeps both platforms completely isolated and independently selectable.
	reg.UpdateAndroidDevices([]PhysicalAndroidDevice{{
		Serial:           "PIXEL8-SER",
		State:            "device",
		Model:            "Pixel_8",
		AndroidVersion:   "15",
		ProxyEnabled:     true,
		ProxyValue:       "127.0.0.1:" + proxyPort,
		USBReverseActive: true,
		WiFiIP:           "192.168.1.40",
	}}, true, "")
	snapBoth := reg.Snapshot(now.Add(4 * time.Second))
	if len(snapBoth.Devices) != 2 {
		t.Fatalf("expected 2 reconciled devices (iOS + Android), got %d", len(snapBoth.Devices))
	}
	verAndroidOn := snapBoth.VerificationForDesktop("android", "")
	if verAndroidOn.DeviceID != "android:PIXEL8-SER" || !verAndroidOn.LANOK || verAndroidOn.SetupPageReached || verAndroidOn.CATrusted {
		t.Errorf("expected Android USB device selected on android tab with LANOK=true, SetupPageReached=false, CATrusted=false, got %+v", verAndroidOn)
	}
	// Passing an iOS device_id while on Android platform must NOT return iOS verification.
	verCrossPlat := snapBoth.VerificationForDesktop("android", "ios:CORE-IOS-16")
	if verCrossPlat.Platform != "android" || verCrossPlat.DeviceID == "ios:CORE-IOS-16" {
		t.Errorf("cross-platform device_id must not leak iOS verification into android tab: %+v", verCrossPlat)
	}

	// 5. Two active iOS clients with 1 USB iPhone MUST NOT falsely merge either IP onto the USB iPhone,
	//    and with no setup session MUST signal AmbiguousMultiDevice rather than guessing.
	regMulti := newPhysicalDeviceRegistry()
	regMulti.UpdateIOSDevices([]PhysicalIOSDevice{{
		Identifier: "USB-IPHONE-ONLY",
		Name:       "My iPhone",
		Platform:   "iOS",
		Transport:  "wired",
		Connected:  true,
	}}, true, "")
	regMulti.UpdateTelemetry(MobileTelemetrySnapshot{
		UpdatedAt: now,
		Available: true,
		Clients: []LANClientStatus{
			{IP: "192.168.1.30", PlatformHint: "ios", LastSeen: now, State: "https_ok"},
			{IP: "192.168.1.31", PlatformHint: "ios", LastSeen: now, State: "https_ok"},
		},
	})
	multiSnap := regMulti.Snapshot(now)
	if usbDev := multiSnap.FindDeviceByIOSID("USB-IPHONE-ONLY"); usbDev == nil || usbDev.IP != "" || usbDev.Traffic != nil {
		t.Errorf("single USB iPhone must NOT absorb one of two distinct iOS Wi-Fi IPs: %+v", usbDev)
	}
	verAmbig := multiSnap.VerificationForDesktop("ios", "")
	if !verAmbig.AmbiguousMultiDevice || verAmbig.ProxyOK {
		t.Errorf("expected AmbiguousMultiDevice=true when 2 iOS clients are active with no session, got %+v", verAmbig)
	}

	// 6. Session/platform-scoped CA trust IP records: DHCP IP reuse across platforms/sessions
	//    must NOT inherit a previous device's CA-trust proof!
	regDHCP := newPhysicalDeviceRegistry()
	iosSess, _ := regDHCP.TouchSetupSession("", "192.168.1.50", "ios", now)
	regDHCP.RecordCATrustProbe(iosSess.SID, "1122334455667788", "192.168.1.50", now)
	if !regDHCP.HasRecentCATrustForIP("192.168.1.50", iosSess.SID, "ios", now) {
		t.Fatalf("expected CA trust valid for owning iOS session")
	}
	if regDHCP.HasRecentCATrustForIP("192.168.1.50", "deadbeefcafebabe", "android", now) {
		t.Errorf("different Android session reusing IP 192.168.1.50 must NOT inherit iOS CA trust")
	}
	// New Android session claiming 192.168.1.50 invalidates stale IP-only CA trust record.
	andSess, _ := regDHCP.TouchSetupSession("", "192.168.1.50", "android", now.Add(time.Second))
	if regDHCP.HasRecentCATrustForIP("192.168.1.50", andSess.SID, "android", now.Add(time.Second)) {
		t.Errorf("stale IP CA trust should have been evicted when Android session took over IP")
	}
}

func TestProfileStateConcurrentAccessRaceFree(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = listProfiles()
				_, _ = selectedProfileCompatibility()
				_ = selectedProfileName()
				_ = profileLoadWarnings()
				_ = isAllowLANEnabled()
			}
		}()
	}
	wg.Wait()
}

// TestSimulatorAndEmulatorFlowNoRegression verifies existing iOS Simulator and Android
// Emulator workflows remain intact alongside the new Physical Devices features.
func TestSimulatorAndEmulatorFlowNoRegression(t *testing.T) {
	// 1. Android Emulator proxy target must remain 10.0.2.2:8899 regardless of AllowLAN state.
	origLAN := isAllowLANEnabled()
	t.Cleanup(func() {
		stateMu.Lock()
		allowLANEnabled = origLAN
		stateMu.Unlock()
	})

	for _, lan := range []bool{false, true} {
		stateMu.Lock()
		allowLANEnabled = lan
		stateMu.Unlock()
		if got := emulatorProxyTarget(); got != "10.0.2.2:8899" {
			t.Errorf("allowLAN=%v: emulatorProxyTarget() = %q, want 10.0.2.2:8899", lan, got)
		}
	}

	// 2. adb discovery continues to cleanly partition emulators vs physical Android devices.
	adbSample := strings.Join([]string{
		"List of devices attached",
		"emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 transport_id:1",
		"emulator-5556          offline model:Pixel_7_API_33 transport_id:2",
		"R3CW1234ABC            device usb:1-1 product:shiba model:Pixel_8 transport_id:3",
	}, "\n")
	disc := parseAdbDevicesOutput(adbSample)
	if len(disc.Emulators) != 1 || disc.Emulators[0].Serial != "emulator-5554" {
		t.Fatalf("expected 1 booted emulator, got %+v", disc.Emulators)
	}
	if len(disc.OfflineEmulators) != 1 || disc.OfflineEmulators[0].Serial != "emulator-5556" {
		t.Fatalf("expected 1 offline emulator, got %+v", disc.OfflineEmulators)
	}
	if len(disc.PhysicalDevices) != 1 || disc.PhysicalDevices[0].Serial != "R3CW1234ABC" {
		t.Fatalf("expected 1 physical Android device, got %+v", disc.PhysicalDevices)
	}

	// 3. On macOS with Xcode simctl available, verify listBootedSimulators() executes cleanly.
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("xcrun"); err == nil {
			sims, err := listBootedSimulators()
			if err != nil {
				t.Logf("simctl unavailable in current test environment (non-fatal): %v", err)
			} else {
				for _, s := range sims {
					if s.UDID == "" || s.DisplayName() == "" {
						t.Errorf("invalid simulator entry: %+v", s)
					}
				}
			}
		}
	}
}

// TestE2EMitmwebLiveTelemetryAndLANLoopbackCompat exercises real mitmweb bound to 0.0.0.0
// (proving LAN mode + loopback simulator/emulator proxy + duplicate-listen_host fix + streaming /flows & /events).
func TestE2EMitmwebLiveTelemetryAndLANLoopbackCompat(t *testing.T) {
	mitmwebBin, err := exec.LookPath("mitmweb")
	if err != nil {
		t.Skip("mitmweb not installed in PATH")
	}
	withTempDiagLog(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
	}))
	defer upstream.Close()

	pPort := freeTCPPort(t)
	wPort := freeTCPPort(t)
	confDir := t.TempDir()
	pw := "e2emobilepw"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Bind listen_host=0.0.0.0 (LAN mode) with lan_loopback_guard.py while keeping web_host=127.0.0.1.
	t.Setenv("HOME", t.TempDir())
	guardPath, err := ensureLANLoopbackGuardScript()
	if err != nil {
		t.Fatalf("ensureLANLoopbackGuardScript: %v", err)
	}

	cmd := exec.CommandContext(ctx, mitmwebBin,
		"--set", "confdir="+confDir,
		"--set", "listen_host=0.0.0.0",
		"--set", fmt.Sprintf("listen_port=%d", pPort),
		"--set", "web_host=127.0.0.1",
		"--set", fmt.Sprintf("web_port=%d", wPort),
		"--set", "web_password="+pw,
		"--no-web-open-browser",
		"-s", guardPath,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mitmweb: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})

	client := &mitmwebClient{
		baseURL:  fmt.Sprintf("http://127.0.0.1:%d", wPort),
		password: pw,
		timeout:  5 * time.Second,
	}

	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		qCtx, qCancel := context.WithTimeout(context.Background(), time.Second)
		_, err := client.GetFlows(qCtx)
		qCancel()
		if err == nil {
			ready = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("mitmweb did not become ready on port %d", wPort)
	}

	// 1. Verify loopback proxy (used by macOS host, iOS Simulator, and Android Emulator 10.0.2.2)
	// still works cleanly when mitmweb is bound to 0.0.0.0 with lan_loopback_guard.py loaded!
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", pPort))
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/ping?mc_probe=livee2etok1234", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 Chrome/131.0")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("loopback proxied request through 0.0.0.0 mitmweb failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected loopback client to reach local upstream with 200, got %d", resp.StatusCode)
	}

	// 2. Verify LAN loopback guard BLOCKS non-loopback LAN clients from proxying into
	// host loopback services (mitmweb, localhost, 127.1 shorthand) with HTTP 403!
	if lanIP := detectPrimaryLANIP(); lanIP != "" {
		lanProxyURL, _ := url.Parse(fmt.Sprintf("http://%s:%d", lanIP, pPort))
		dialer := &net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(lanIP)},
			Timeout:   3 * time.Second,
		}
		lanHTTPClient := &http.Client{
			Transport: &http.Transport{
				Proxy:       http.ProxyURL(lanProxyURL),
				DialContext: dialer.DialContext,
			},
			Timeout: 5 * time.Second,
		}
		for _, target := range []string{
			fmt.Sprintf("http://127.0.0.1:%d/", wPort),
			fmt.Sprintf("http://localhost:%d/", wPort),
			fmt.Sprintf("http://127.1:%d/", wPort),
			upstream.URL + "/secret",
		} {
			bResp, bErr := lanHTTPClient.Get(target)
			if bErr != nil {
				t.Fatalf("expected 403 HTTP response from LAN loopback guard for %s, got transport err: %v", target, bErr)
			}
			bResp.Body.Close()
			if bResp.StatusCode != http.StatusForbidden {
				t.Errorf("LAN loopback guard MUST block %s with 403, got %d", target, bResp.StatusCode)
			}
		}
	}

	qCtx, qCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer qCancel()
	flows, err := client.GetFlows(qCtx)
	if err != nil {
		t.Fatalf("GetFlows failed: %v", err)
	}
	events, err := client.GetEvents(qCtx)
	if err != nil {
		t.Fatalf("GetEvents failed: %v", err)
	}

	// Verify probe token AND verify emulator-disambiguation (false vs true).
	clientsNoUSB, probes, _, _ := summarizeLANClients(flows, events, time.Now(), map[string]time.Time{}, false, false)
	if _, ok := probes["livee2etok1234"]; !ok {
		t.Fatalf("expected livee2etok1234 in probe observations, got probes=%+v flows=%d", probes, len(flows))
	}
	for _, cl := range clientsNoUSB {
		if cl.USBReverse {
			t.Errorf("did not expect USBReverse when no physical Android USB proxy is active")
		}
	}

	clientsUSB, _, _, _ := summarizeLANClients(flows, events, time.Now(), map[string]time.Time{}, true, false)
	foundUSBAndroid := false
	for _, cl := range clientsUSB {
		if cl.USBReverse && cl.PlatformHint == "android" {
			foundUSBAndroid = true
		}
	}
	if !foundUSBAndroid {
		t.Errorf("expected USBReverse Android client when hasUSBAndroidProxy=true, got %+v", clientsUSB)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
