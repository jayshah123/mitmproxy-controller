package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func allocateFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitForMitmwebReady(t *testing.T, client *mitmwebClient, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		_, _, err := client.authenticatedSession(ctx)
		cancel()
		if err == nil {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("mitmweb at %s did not become ready within %s", client.baseURL, timeout)
}

func TestMitmWebConfigURLs(t *testing.T) {
	cases := []struct {
		name      string
		cfg       mitmWebConfig
		wantHost  string
		wantBase  string
		wantAuth  string
	}{
		{
			name:     "default loopback with token",
			cfg:      mitmWebConfig{Host: "127.0.0.1", Port: "8898", Password: "secret"},
			wantHost: "127.0.0.1",
			wantBase: "http://127.0.0.1:8898",
			wantAuth: "http://127.0.0.1:8898/?token=secret",
		},
		{
			name:     "wildcard ipv4 maps to loopback",
			cfg:      mitmWebConfig{Host: "0.0.0.0", Port: "9098", Password: "abc"},
			wantHost: "127.0.0.1",
			wantBase: "http://127.0.0.1:9098",
			wantAuth: "http://127.0.0.1:9098/?token=abc",
		},
		{
			name:     "wildcard ipv6 maps to loopback",
			cfg:      mitmWebConfig{Host: "::", Port: "8081", Password: ""},
			wantHost: "127.0.0.1",
			wantBase: "http://127.0.0.1:8081",
			wantAuth: "http://127.0.0.1:8081/",
		},
		{
			name:     "explicit ipv6 loopback bracketed",
			cfg:      mitmWebConfig{Host: "::1", Port: "8898", Password: "tok"},
			wantHost: "::1",
			wantBase: "http://[::1]:8898",
			wantAuth: "http://[::1]:8898/?token=tok",
		},
		{
			name:     "special characters escaped in token",
			cfg:      mitmWebConfig{Host: "127.0.0.1", Port: "8898", Password: "a+b/c=d&e"},
			wantHost: "127.0.0.1",
			wantBase: "http://127.0.0.1:8898",
			wantAuth: "http://127.0.0.1:8898/?token=a%2Bb%2Fc%3Dd%26e",
		},
		{
			name:     "empty host and port fall back to defaults",
			cfg:      mitmWebConfig{Host: "", Port: "", Password: ""},
			wantHost: "127.0.0.1",
			wantBase: "http://127.0.0.1:8898",
			wantAuth: "http://127.0.0.1:8898/",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.browserHost(); got != tc.wantHost {
				t.Errorf("browserHost() = %q, want %q", got, tc.wantHost)
			}
			if got := tc.cfg.baseURL(); got != tc.wantBase {
				t.Errorf("baseURL() = %q, want %q", got, tc.wantBase)
			}
			if got := tc.cfg.authenticatedURL(); got != tc.wantAuth {
				t.Errorf("authenticatedURL() = %q, want %q", got, tc.wantAuth)
			}
		})
	}
}

func TestEffectiveWebConfigAndProfileWebUICompat(t *testing.T) {
	dir := t.TempDir()

	t.Run("default profile uses runtime password and defaults", func(t *testing.T) {
		p := ServiceProfile{
			ID:         "default",
			Name:       "Default",
			FilePath:   filepath.Join(dir, "default.yaml"),
			SetOptions: map[string]string{},
		}
		populateProfileDerivedFields(&p)
		if !p.WebUICompat {
			t.Fatalf("expected WebUICompat=true, warnings=%v", p.Warnings)
		}
		cfg := effectiveWebConfigForProfile(p)
		if cfg.Host != proxyHost || cfg.Port != webUIPort || cfg.Password != getMitmWebPassword() {
			t.Fatalf("unexpected default web config: %+v", cfg)
		}
	})

	t.Run("custom web_password remains Web UI compatible", func(t *testing.T) {
		p := ServiceProfile{
			ID:         "custom-pass",
			Name:       "Custom Pass",
			FilePath:   filepath.Join(dir, "custom-pass.yaml"),
			SetOptions: map[string]string{"web_password": "mitmcontroller"},
		}
		populateProfileDerivedFields(&p)
		if !p.WebUICompat {
			t.Fatalf("expected WebUICompat=true with custom web_password, warnings=%v", p.Warnings)
		}
		cfg := effectiveWebConfigForProfile(p)
		if cfg.Password != "mitmcontroller" {
			t.Fatalf("expected password=mitmcontroller, got %q", cfg.Password)
		}
	})

	t.Run("custom web_port remains Web UI compatible", func(t *testing.T) {
		p := ServiceProfile{
			ID:         "custom-port",
			Name:       "Custom Port",
			FilePath:   filepath.Join(dir, "custom-port.yaml"),
			SetOptions: map[string]string{"web_port": "9098"},
		}
		populateProfileDerivedFields(&p)
		if !p.WebUICompat {
			t.Fatalf("expected WebUICompat=true with custom web_port, warnings=%v", p.Warnings)
		}
		cfg := effectiveWebConfigForProfile(p)
		if cfg.Port != "9098" || cfg.baseURL() != "http://127.0.0.1:9098" {
			t.Fatalf("unexpected custom port config: %+v", cfg)
		}
	})

	t.Run("non-loopback web_host remains compatible with warning", func(t *testing.T) {
		p := ServiceProfile{
			ID:         "lan-web",
			Name:       "LAN Web",
			FilePath:   filepath.Join(dir, "lan-web.yaml"),
			SetOptions: map[string]string{"web_host": "0.0.0.0"},
		}
		populateProfileDerivedFields(&p)
		if !p.WebUICompat {
			t.Fatalf("expected WebUICompat=true with web_host=0.0.0.0, warnings=%v", p.Warnings)
		}
		joined := strings.Join(p.Warnings, "; ")
		if !strings.Contains(joined, "web_host override exposes mitmweb beyond localhost") {
			t.Errorf("expected non-loopback web_host warning, got %v", p.Warnings)
		}
		if got := effectiveWebConfigForProfile(p).baseURL(); got != "http://127.0.0.1:8898" {
			t.Errorf("expected browser baseURL to map 0.0.0.0 to 127.0.0.1, got %q", got)
		}
	})

	for _, badPort := range []string{"abc", "0", "70000", "-1"} {
		t.Run("invalid web_port "+badPort, func(t *testing.T) {
			p := ServiceProfile{
				ID:         "bad-port",
				Name:       "Bad Port",
				FilePath:   filepath.Join(dir, "bad-port.yaml"),
				SetOptions: map[string]string{"web_port": badPort},
			}
			populateProfileDerivedFields(&p)
			if p.WebUICompat {
				t.Fatalf("expected WebUICompat=false for web_port=%q", badPort)
			}
		})
	}
}

func TestMitmwebClientAuthAndClearMock(t *testing.T) {
	const wantPassword = "secret-pass"
	const wantXSRF = "xsrf-token-123"
	var requireAuth = true
	var cleared bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			if requireAuth {
				if r.URL.Query().Get("token") != wantPassword {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			} else if r.URL.RawQuery != "" {
				http.Error(w, "unexpected query for passwordless auth: "+r.URL.RawQuery, http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "mitmweb_auth", Value: "ok", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "_xsrf", Value: wantXSRF, Path: "/"})
			w.WriteHeader(http.StatusOK)
		case "/clear":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if r.Header.Get("X-XSRFToken") != wantXSRF {
				http.Error(w, "missing xsrf", http.StatusForbidden)
				return
			}
			if _, err := r.Cookie("mitmweb_auth"); err != nil {
				http.Error(w, "missing auth cookie", http.StatusUnauthorized)
				return
			}
			cleared = true
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	diagPath := withTempDiagLog(t)
	ctx := context.Background()

	// Password auth + clear
	client := &mitmwebClient{baseURL: srv.URL, password: wantPassword, timeout: 5 * time.Second}
	if err := clearLiveFlowsWithClient(ctx, client); err != nil {
		t.Fatalf("clearLiveFlowsWithClient: %v", err)
	}
	if !cleared {
		t.Fatalf("expected server /clear to be invoked")
	}

	// Passwordless auth (must not append ?token=)
	requireAuth = false
	cleared = false
	noPassClient := &mitmwebClient{baseURL: srv.URL, password: "", timeout: 5 * time.Second}
	if err := clearLiveFlowsWithClient(ctx, noPassClient); err != nil {
		t.Fatalf("passwordless clearLiveFlowsWithClient: %v", err)
	}
	if !cleared {
		t.Fatalf("expected passwordless server /clear to be invoked")
	}

	// Bad password should fail and log an ERROR diagnostic entry
	requireAuth = true
	badClient := &mitmwebClient{baseURL: srv.URL, password: "wrong", timeout: 5 * time.Second}
	if err := clearLiveFlowsWithClient(ctx, badClient); err == nil {
		t.Fatalf("expected error with wrong password")
	}

	// Connection error must redact ?token=<secret>
	const leakSecret = "super-secret-query-token"
	deadClient := &mitmwebClient{baseURL: "http://127.0.0.1:1", password: leakSecret, timeout: 2 * time.Second}
	_, _, err := deadClient.authenticatedSession(ctx)
	if err == nil {
		t.Fatalf("expected connect error against port 1")
	}
	if strings.Contains(err.Error(), leakSecret) {
		t.Errorf("authenticatedSession leaked password in error: %v", err)
	}

	diagBytes, err := os.ReadFile(diagPath)
	if err != nil {
		t.Fatalf("read diagnostics.log: %v", err)
	}
	diag := string(diagBytes)
	if !strings.Contains(diag, "[INFO] [webui] cleared live mitmweb flows") {
		t.Errorf("expected INFO clear log in diagnostics.log, got:\n%s", diag)
	}
	if !strings.Contains(diag, "[ERROR] [webui] clear live flows failed") {
		t.Errorf("expected ERROR clear failure log in diagnostics.log, got:\n%s", diag)
	}
}

// TestE2EMitmwebWebUIAndClearFlows exercises the real mitmweb binary end-to-end:
// authenticated browser URL returns HTTP 200 -> proxied request appears in GetFlows ->
// POST /clear empties GetFlows -> [webui] diagnostics entries are recorded.
func TestE2EMitmwebWebUIAndClearFlows(t *testing.T) {
	mitmwebBin := findMitmBinary("mitmweb")
	if mitmwebBin == "" {
		t.Skip("mitmweb not found; skipping live E2E test")
	}

	diagPath := withTempDiagLog(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("webui-e2e-ok"))
	}))
	defer upstream.Close()

	proxyPortNum := allocateFreePort(t)
	webPortNum := allocateFreePort(t)
	confDir := t.TempDir()
	const testPassword = "e2e-webui-password"

	cfg := mitmWebConfig{
		Host:     "127.0.0.1",
		Port:     fmt.Sprintf("%d", webPortNum),
		Password: testPassword,
	}

	cmd := exec.Command(
		mitmwebBin,
		"--set", "confdir="+confDir,
		"--set", "listen_host=127.0.0.1",
		"--set", fmt.Sprintf("listen_port=%d", proxyPortNum),
		"--set", "web_host="+cfg.Host,
		"--set", "web_port="+cfg.Port,
		"--set", "web_password="+cfg.Password,
		"--no-web-open-browser",
	)
	configureMitmCmd(cmd)
	var mitmOut strings.Builder
	cmd.Stdout = &mitmOut
	cmd.Stderr = &mitmOut

	if err := cmd.Start(); err != nil {
		t.Fatalf("start mitmweb: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = terminateProcessGracefully(cmd.Process, 2*time.Second)
			<-exited
		}
	})

	webClient := &mitmwebClient{
		baseURL:  cfg.baseURL(),
		password: cfg.Password,
		timeout:  10 * time.Second,
	}
	waitForMitmwebReady(t, webClient, 15*time.Second)

	// 1. Verify the exact authenticated browser URL opened by "View Flows (Web UI)" returns HTTP 200.
	browserResp, err := http.Get(cfg.authenticatedURL())
	if err != nil {
		t.Fatalf("GET authenticated Web UI URL failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(browserResp.Body, 1<<20))
	_ = browserResp.Body.Close()
	if browserResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated Web UI URL status = %d, want 200", browserResp.StatusCode)
	}

	// 2. Send a proxied request and verify it shows up in GetFlows.
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPortNum))
	proxiedClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}
	resp, err := proxiedClient.Get(upstream.URL + "/hello-webui")
	if err != nil {
		t.Fatalf("proxied GET failed: %v\nmitmweb output:\n%s", err, mitmOut.String())
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied GET status = %d, want 200", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	flowsBefore, err := webClient.GetFlows(ctx)
	if err != nil {
		t.Fatalf("GetFlows before clear failed: %v", err)
	}
	if len(flowsBefore) == 0 {
		t.Fatalf("expected at least 1 flow before clear, got 0")
	}

	// 3. Clear live flows and confirm GetFlows is empty.
	if err := clearLiveFlowsWithClient(ctx, webClient); err != nil {
		t.Fatalf("clearLiveFlowsWithClient failed: %v\nmitmweb stderr:\n%s", err, mitmOut.String())
	}
	flowsAfter, err := webClient.GetFlows(ctx)
	if err != nil {
		t.Fatalf("GetFlows after clear failed: %v", err)
	}
	if len(flowsAfter) != 0 {
		t.Fatalf("expected 0 flows after clear, got %d", len(flowsAfter))
	}

	// 4. Verify [webui] entries in diagnostics.log.
	diagData, err := os.ReadFile(diagPath)
	if err != nil {
		t.Fatalf("read diagnostics.log: %v", err)
	}
	diag := string(diagData)
	for _, want := range []string{
		"[INFO] [webui] clearing live mitmweb flows",
		"[INFO] [webui] cleared live mitmweb flows",
	} {
		if !strings.Contains(diag, want) {
			t.Errorf("diagnostics.log missing %q\nfull diagnostics.log:\n%s", want, diag)
		}
	}
}
