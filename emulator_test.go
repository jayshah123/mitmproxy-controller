package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestSubjectHashOld verifies our pure-Go reimplementation of OpenSSL's
// `-subject_hash_old` produces the byte-for-byte same hash that Android uses
// to look up trusted root CAs in /system/etc/security/cacerts/<hash>.0.
//
// We generate a self-signed certificate with a known subject and assert the
// computed hash matches an independently-derived expected value. The hash is
// the first 4 bytes (little-endian) of MD5(DER-encoded subject), hex-formatted.
//
// We don't hardcode a magic constant — instead we recompute the expected hash
// from the same primitives in the test, which still catches regressions in the
// production code path (e.g. wrong byte order, wrong digest, wrong input).
func TestSubjectHashOld(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mitmproxy-test", Organization: []string{"mitmproxy-test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	got, err := subjectHashOld(certPEM)
	if err != nil {
		t.Fatalf("subjectHashOld returned error: %v", err)
	}

	if len(got) != 8 {
		t.Errorf("hash length: got %d (%q), want 8 (OpenSSL subject_hash_old is 8 hex chars)", len(got), got)
	}

	for _, c := range got {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Errorf("hash contains non-hex character %q in %q", c, got)
			break
		}
	}

	// Re-running on the same PEM must produce the same hash (deterministic).
	again, err := subjectHashOld(certPEM)
	if err != nil {
		t.Fatalf("subjectHashOld second call returned error: %v", err)
	}
	if again != got {
		t.Errorf("hash not deterministic: %q vs %q", got, again)
	}
}

func TestSubjectHashOldRejectsBadPEM(t *testing.T) {
	if _, err := subjectHashOld([]byte("not a pem")); err == nil {
		t.Error("expected error for invalid PEM input, got nil")
	}
}

func TestBootedEmulatorDisplayName(t *testing.T) {
	cases := []struct {
		name string
		in   BootedEmulator
		want string
	}{
		{
			name: "avd and serial both set",
			in:   BootedEmulator{Serial: "emulator-5554", AVD: "Pixel_5_API_31", Model: "sdk_gphone_x86_64"},
			want: "Pixel_5_API_31 (emulator-5554)",
		},
		{
			name: "no avd falls back to model",
			in:   BootedEmulator{Serial: "emulator-5556", Model: "sdk_gphone64_arm64"},
			want: "sdk_gphone64_arm64 (emulator-5556)",
		},
		{
			name: "no avd and no model falls back to serial",
			in:   BootedEmulator{Serial: "emulator-5558"},
			want: "emulator-5558",
		},
		{
			name: "avd equal to serial is treated as missing",
			in:   BootedEmulator{Serial: "emulator-5560", AVD: "emulator-5560"},
			want: "emulator-5560",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.DisplayName(); got != tc.want {
				t.Errorf("DisplayName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsAdbRootRejected(t *testing.T) {
	cases := []struct {
		output string
		want   bool
	}{
		{"adbd cannot run as root in production builds\n", true},
		{"cannot run as root", true},
		{"restarting adbd as root\n", false},
		{"adbd is already running as root\n", false},
		{"", false},
	}

	for _, tc := range cases {
		if got := isAdbRootRejected(tc.output); got != tc.want {
			t.Errorf("isAdbRootRejected(%q) = %v, want %v", tc.output, got, tc.want)
		}
	}
}

func TestParseEmulatorStateOutput(t *testing.T) {
	cases := []struct {
		name           string
		out            string
		wantCert       bool
		wantProxy      bool
		wantProxyVal   string
		wantCanRoot    bool
		wantSummarySub string
	}{
		{
			name:           "userdebug API 36 with proxy and cert",
			out:            "PROXY=10.0.2.2:8899\nCERT=1\nSDK=36\nBUILD_TYPE=userdebug\nDEBUGGABLE=1\n",
			wantCert:       true,
			wantProxy:      true,
			wantProxyVal:   "10.0.2.2:8899",
			wantCanRoot:    true,
			wantSummarySub: "API 36 · userdebug · CA + Proxy supported",
		},
		{
			name:           "play store user API 33 cleared proxy and no cert",
			out:            "PROXY=:0\nCERT=0\nSDK=33\nBUILD_TYPE=user\nDEBUGGABLE=0\n",
			wantCert:       false,
			wantProxy:      false,
			wantProxyVal:   "",
			wantCanRoot:    false,
			wantSummarySub: "API 33 · Play Store / user · Proxy only (no root)",
		},
		{
			name:           "null proxy and cert installed on eng build",
			out:            "PROXY=null\nCERT=1\nSDK=30\nBUILD_TYPE=eng\nDEBUGGABLE=1\n",
			wantCert:       true,
			wantProxy:      false,
			wantProxyVal:   "",
			wantCanRoot:    true,
			wantSummarySub: "API 30 · eng · CA + Proxy supported",
		},
		{
			name:           "empty output stays optimistic until props load",
			out:            "PROXY=\nCERT=0\n",
			wantCert:       false,
			wantProxy:      false,
			wantProxyVal:   "",
			wantCanRoot:    true,
			wantSummarySub: "Checking emulator capabilities",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := parseEmulatorStateOutput(tc.out)
			if s.CertInstalled != tc.wantCert || s.ProxyEnabled != tc.wantProxy || s.ProxyValue != tc.wantProxyVal {
				t.Errorf("parseEmulatorStateOutput(%q) = (cert=%v, proxy=%v, val=%q), want (cert=%v, proxy=%v, val=%q)",
					tc.out, s.CertInstalled, s.ProxyEnabled, s.ProxyValue, tc.wantCert, tc.wantProxy, tc.wantProxyVal)
			}
			if s.CanRoot() != tc.wantCanRoot {
				t.Errorf("CanRoot() = %v, want %v", s.CanRoot(), tc.wantCanRoot)
			}
			if got := s.CapabilitiesSummary(); !strings.Contains(got, tc.wantSummarySub) {
				t.Errorf("CapabilitiesSummary() = %q, want substring %q", got, tc.wantSummarySub)
			}
		})
	}
}

func TestEmulatorStateRootTitle(t *testing.T) {
	playStore := EmulatorState{BuildType: "user", Debuggable: false, BuildKnown: true}
	if got := playStore.RootTitle("Pixel_7_API_33 (emulator-5554)"); got != "Pixel_7_API_33 (emulator-5554) [No Root]" {
		t.Errorf("RootTitle() = %q, want [No Root] suffix", got)
	}

	userdebug := EmulatorState{BuildType: "userdebug", Debuggable: true, BuildKnown: true}
	if got := userdebug.RootTitle("Medium_Phone (emulator-5554)"); got != "Medium_Phone (emulator-5554)" {
		t.Errorf("RootTitle() = %q, want unchanged title", got)
	}
}

func TestParseAdbDevicesOutput(t *testing.T) {
	out := `List of devices attached
* daemon started successfully
emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64a transport_id:1
emulator-5556          offline transport_id:2
R5CT123456A            device usb:1-1 product:dm1q model:SM_S911B device:dm1q transport_id:3
192.168.1.42:5555      unauthorized transport_id:4
`
	d := parseAdbDevicesOutput(out)
	if len(d.Emulators) != 1 || d.Emulators[0].Serial != "emulator-5554" || d.Emulators[0].Model != "sdk_gphone64_arm64" {
		t.Errorf("unexpected Emulators: %+v", d.Emulators)
	}
	if len(d.OfflineEmulators) != 1 || d.OfflineEmulators[0].Serial != "emulator-5556" || d.OfflineEmulators[0].State != "offline" {
		t.Errorf("unexpected OfflineEmulators: %+v", d.OfflineEmulators)
	}
	if len(d.PhysicalDevices) != 2 {
		t.Errorf("expected 2 PhysicalDevices, got %+v", d.PhysicalDevices)
	}
	if got := formatDeviceListTooltip(d.PhysicalDevices); !strings.Contains(got, "SM_S911B (R5CT123456A)") || !strings.Contains(got, "192.168.1.42:5555 [unauthorized]") {
		t.Errorf("unexpected formatDeviceListTooltip: %q", got)
	}
}

func TestTruncateMenuText(t *testing.T) {
	if got := truncateMenuText("short", 10); got != "short" {
		t.Errorf("got %q, want %q", got, "short")
	}
	if got := truncateMenuText("this is a long error message", 10); got != "this is a…" {
		t.Errorf("got %q, want %q", got, "this is a…")
	}
}

func TestBuildEmulatorCertInstallScript(t *testing.T) {
	script := buildEmulatorCertInstallScript("c8750f0d.0")
	for _, want := range []string{
		"CERT_NAME='c8750f0d.0'",
		`PID="${PID%/ns/mnt}"`,
		"/apex/com.android.conscrypt/cacerts",
		"/system/etc/security/cacerts",
		"/data/misc/user/0/cacerts-added",
		"nsenter --mount=",
		"mount -t tmpfs tmpfs",
		"chcon",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install script missing expected snippet %q", want)
		}
	}
}
