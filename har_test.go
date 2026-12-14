package main

import (
	"context"
	"encoding/json"
	"errors"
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

type harDocument struct {
	Log struct {
		Version string `json:"version"`
		Entries []struct {
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
			Response struct {
				Status int `json:"status"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

func withTempDiagLog(t *testing.T) string {
	t.Helper()
	origPathFn := appDiagLogger.pathFn
	logPath := filepath.Join(t.TempDir(), "diagnostics.log")
	appDiagLogger.mu.Lock()
	appDiagLogger.pathFn = func() string { return logPath }
	appDiagLogger.seenOnce = map[string]string{}
	appDiagLogger.mu.Unlock()
	t.Cleanup(func() {
		appDiagLogger.mu.Lock()
		appDiagLogger.pathFn = origPathFn
		appDiagLogger.seenOnce = map[string]string{}
		appDiagLogger.mu.Unlock()
	})
	return logPath
}

func TestFormatCaptureSessionLabel(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.Local)

	cases := []struct {
		name    string
		session CaptureSession
		want    string
	}{
		{
			name: "today live",
			session: CaptureSession{
				Filename:  "flows-20261214-093512.mitm",
				SizeBytes: 1500 * 1024,
				IsLive:    true,
			},
			want: "Today 09:35:12 (1.5 MB) · Live",
		},
		{
			name: "yesterday",
			session: CaptureSession{
				Filename:  "flows-20261213-184421.mitm",
				SizeBytes: 840 * 1024,
			},
			want: "Yesterday 18:44:21 (840.0 KB)",
		},
		{
			name: "same year older empty",
			session: CaptureSession{
				Filename:  "flows-20261210-140533.mitm",
				SizeBytes: 0,
			},
			want: "Dec 10 14:05:33 (empty)",
		},
		{
			name: "previous year",
			session: CaptureSession{
				Filename:  "flows-20251105-081500.mitm",
				SizeBytes: 512,
			},
			want: "2025-11-05 08:15:00 (512 B)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatCaptureSessionLabel(tc.session, now)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestListCaptureSessionsSortingAndLimit(t *testing.T) {
	dir := t.TempDir()
	files := []struct {
		name    string
		content string
		mod     time.Time
	}{
		{"flows-20261212-100000.mitm", "a", time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)},
		{"flows-20261214-080000.mitm", "bb", time.Date(2026, 12, 14, 8, 0, 0, 0, time.Local)},
		{"flows-20261213-090000.mitm", "ccc", time.Date(2026, 12, 13, 9, 0, 0, 0, time.Local)},
		{"notes.txt", "ignore me", time.Date(2026, 12, 14, 11, 0, 0, 0, time.Local)},
	}
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if err := os.WriteFile(p, []byte(f.content), 0644); err != nil {
			t.Fatalf("write %s: %v", f.name, err)
		}
		if err := os.Chtimes(p, f.mod, f.mod); err != nil {
			t.Fatalf("chtimes %s: %v", f.name, err)
		}
	}

	livePath := filepath.Join(dir, "flows-20261212-100000.mitm")
	sessions := listCaptureSessions(dir, livePath, true, 2)
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions due to limit, got %d", len(sessions))
	}
	if sessions[0].Filename != "flows-20261212-100000.mitm" || !sessions[0].IsLive {
		t.Errorf("expected live session first, got %+v", sessions[0])
	}
	if sessions[1].Filename != "flows-20261214-080000.mitm" || sessions[1].IsLive {
		t.Errorf("expected newest non-live session second, got %+v", sessions[1])
	}
}

func TestNextAvailableHarPathCollisionGuard(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 14, 9, 45, 12, 0, time.Local)

	first := nextAvailableHarPath(dir, now)
	if filepath.Base(first) != "mitmproxy-20261214-094512.har" {
		t.Fatalf("unexpected first path: %s", first)
	}
	if err := os.WriteFile(first, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}

	second := nextAvailableHarPath(dir, now)
	if filepath.Base(second) != "mitmproxy-20261214-094512-2.har" {
		t.Fatalf("unexpected second path: %s", second)
	}

	past := nextAvailableHarPathForCapture(dir, "flows-20261213-184421.mitm", now)
	if filepath.Base(past) != "mitmproxy-20261213-184421.har" {
		t.Fatalf("unexpected past capture path: %s", past)
	}
}

func TestMitmwebClientAuthClearAndDumpMock(t *testing.T) {
	const wantPassword = "secret-pass"
	const wantXSRF = "xsrf-token-123"
	var cleared bool
	dumpPayload := []byte("mock-mitm-bytes")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			if r.URL.Query().Get("token") != wantPassword {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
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
		case "/flows/dump":
			if _, err := r.Cookie("mitmweb_auth"); err != nil {
				http.Error(w, "missing auth cookie", http.StatusUnauthorized)
				return
			}
			if cleared {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(dumpPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	diagPath := withTempDiagLog(t)
	ctx := context.Background()
	client := &mitmwebClient{baseURL: srv.URL, password: wantPassword, timeout: 5 * time.Second}

	got, err := client.DumpFlows(ctx)
	if err != nil {
		t.Fatalf("DumpFlows before clear: %v", err)
	}
	if string(got) != string(dumpPayload) {
		t.Fatalf("unexpected dump bytes: %q", string(got))
	}

	if err := clearLiveFlowsWithClient(ctx, client); err != nil {
		t.Fatalf("clearLiveFlowsWithClient: %v", err)
	}
	if !cleared {
		t.Fatalf("expected server /clear to be invoked")
	}

	gotAfter, err := client.DumpFlows(ctx)
	if err != nil {
		t.Fatalf("DumpFlows after clear: %v", err)
	}
	if len(gotAfter) != 0 {
		t.Fatalf("expected empty dump after clear, got %d bytes", len(gotAfter))
	}

	// Bad password should fail and log an ERROR diagnostic entry
	badClient := &mitmwebClient{baseURL: srv.URL, password: "wrong", timeout: 5 * time.Second}
	if err := clearLiveFlowsWithClient(ctx, badClient); err == nil {
		t.Fatalf("expected error with wrong password")
	}

	diagBytes, err := os.ReadFile(diagPath)
	if err != nil {
		t.Fatalf("read diagnostics.log: %v", err)
	}
	diag := string(diagBytes)
	if !strings.Contains(diag, "[INFO] [har] cleared live mitmweb flows") {
		t.Errorf("expected INFO clear log in diagnostics.log, got:\n%s", diag)
	}
	if !strings.Contains(diag, "[ERROR] [har] clear live flows failed") {
		t.Errorf("expected ERROR clear failure log in diagnostics.log, got:\n%s", diag)
	}
}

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

func parseHarFile(t *testing.T, path string) harDocument {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read HAR %q: %v", path, err)
	}
	var doc harDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal HAR %q: %v", path, err)
	}
	if doc.Log.Version == "" {
		t.Fatalf("HAR %q missing log.version", path)
	}
	return doc
}

func harContainsPath(doc harDocument, pathSuffix string) (bool, int) {
	for _, entry := range doc.Log.Entries {
		if strings.HasSuffix(entry.Request.URL, pathSuffix) {
			return true, entry.Response.Status
		}
	}
	return false, 0
}

// TestE2EMitmwebClearAndHarExport exercises the real mitmweb + mitmdump binaries
// end-to-end: proxy capture -> live HAR export -> POST /clear -> empty guard ->
// post-clear capture -> live HAR export (only post-clear flows) -> graceful stop ->
// fallback & past capture HAR export (full raw -w log preserved) -> diagnostics.log checks.
func TestE2EMitmwebClearAndHarExport(t *testing.T) {
	mitmwebBin, err := exec.LookPath("mitmweb")
	if err != nil {
		t.Skip("mitmweb not found in PATH; skipping live E2E test")
	}
	if findMitmdumpBinary() == "" {
		t.Skip("mitmdump not found in PATH; skipping live E2E test")
	}

	diagPath := withTempDiagLog(t)

	// Local upstream server (plain HTTP so no CA trust required)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/before-clear":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("noisy-background-response"))
		case "/after-clear-ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("clean-repro-ok"))
		case "/after-clear-err":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("checkout-boom"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	proxyPortNum := allocateFreePort(t)
	webPortNum := allocateFreePort(t)
	confDir := t.TempDir()
	logsDir := t.TempDir()
	exportsDir := t.TempDir()
	liveLogPath := filepath.Join(logsDir, "flows-20261214-100000.mitm")
	const testPassword = "e2e-test-password"

	cmd := exec.Command(
		mitmwebBin,
		"--set", "confdir="+confDir,
		"--set", "listen_host=127.0.0.1",
		"--set", fmt.Sprintf("listen_port=%d", proxyPortNum),
		"--set", "web_host=127.0.0.1",
		"--set", fmt.Sprintf("web_port=%d", webPortNum),
		"--set", "web_password="+testPassword,
		"--no-web-open-browser",
		"-w", liveLogPath,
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
		baseURL:  fmt.Sprintf("http://127.0.0.1:%d", webPortNum),
		password: testPassword,
		timeout:  10 * time.Second,
	}
	waitForMitmwebReady(t, webClient, 15*time.Second)

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPortNum))
	proxiedClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}

	doProxiedGet := func(path string, wantStatus int) {
		t.Helper()
		resp, err := proxiedClient.Get(upstream.URL + path)
		if err != nil {
			t.Fatalf("proxied GET %s failed: %v\nmitmweb output:\n%s", path, err, mitmOut.String())
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("proxied GET %s status = %d, want %d", path, resp.StatusCode, wantStatus)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Capture pre-clear request
	doProxiedGet("/before-clear", http.StatusOK)

	// 2. Live HAR export BEFORE clear -> must contain /before-clear
	preClearRes, err := exportCurrentFlowsWithClient(ctx, webClient, true, liveLogPath, logsDir, exportsDir)
	if err != nil {
		t.Fatalf("pre-clear live HAR export failed: %v", err)
	}
	if preClearRes.Source != "live" {
		t.Errorf("expected source=live, got %q", preClearRes.Source)
	}
	preDoc := parseHarFile(t, preClearRes.OutputPath)
	if ok, status := harContainsPath(preDoc, "/before-clear"); !ok || status != 200 {
		t.Fatalf("pre-clear HAR missing /before-clear (200); entries=%+v", preDoc.Log.Entries)
	}

	// 3. Clear Flows via real mitmweb POST /clear
	if err := clearLiveFlowsWithClient(ctx, webClient); err != nil {
		t.Fatalf("clearLiveFlowsWithClient failed: %v\nmitmweb stderr:\n%s", err, mitmOut.String())
	}

	// Exporting immediately after clear must return errNoFlowsToExport (and NOT fall back to noisy -w file)
	if _, err := exportCurrentFlowsWithClient(ctx, webClient, true, liveLogPath, logsDir, exportsDir); !errors.Is(err, errNoFlowsToExport) {
		t.Fatalf("expected errNoFlowsToExport right after clear, got: %v", err)
	}

	// 4. Reproduce post-clear traffic and export live HAR -> must contain ONLY post-clear flows
	doProxiedGet("/after-clear-ok", http.StatusOK)
	doProxiedGet("/after-clear-err", http.StatusInternalServerError)

	postClearRes, err := exportCurrentFlowsWithClient(ctx, webClient, true, liveLogPath, logsDir, exportsDir)
	if err != nil {
		t.Fatalf("post-clear live HAR export failed: %v", err)
	}
	if postClearRes.Source != "live" {
		t.Errorf("expected source=live, got %q", postClearRes.Source)
	}
	postDoc := parseHarFile(t, postClearRes.OutputPath)
	if ok, _ := harContainsPath(postDoc, "/before-clear"); ok {
		t.Fatalf("post-clear HAR should NOT contain /before-clear; entries=%+v", postDoc.Log.Entries)
	}
	if ok, status := harContainsPath(postDoc, "/after-clear-ok"); !ok || status != 200 {
		t.Fatalf("post-clear HAR missing /after-clear-ok (200); entries=%+v", postDoc.Log.Entries)
	}
	if ok, status := harContainsPath(postDoc, "/after-clear-err"); !ok || status != 500 {
		t.Fatalf("post-clear HAR missing /after-clear-err (500); entries=%+v", postDoc.Log.Entries)
	}

	// 5. Test live->disk fallback when mitmweb endpoint is unreachable
	brokenClient := &mitmwebClient{baseURL: "http://127.0.0.1:1", password: testPassword, timeout: 1 * time.Second}
	fallbackRes, err := exportCurrentFlowsWithClient(ctx, brokenClient, true, liveLogPath, logsDir, exportsDir)
	if err != nil {
		t.Fatalf("live fallback HAR export failed: %v", err)
	}
	if fallbackRes.Source != "live-fallback" {
		t.Errorf("expected source=live-fallback, got %q", fallbackRes.Source)
	}

	// 6. Gracefully stop mitmweb and verify full raw -w log preserved for Past Capture + Stopped export
	if err := terminateProcessGracefully(cmd.Process, 3*time.Second); err != nil {
		t.Fatalf("terminateProcessGracefully: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatalf("mitmweb did not exit after graceful termination")
	}

	pastRes, err := exportPastCaptureToHar(ctx, liveLogPath, exportsDir)
	if err != nil {
		t.Fatalf("exportPastCaptureToHar failed: %v", err)
	}
	if pastRes.Source != "past-file" {
		t.Errorf("expected source=past-file, got %q", pastRes.Source)
	}
	pastDoc := parseHarFile(t, pastRes.OutputPath)
	for _, wantPath := range []string{"/before-clear", "/after-clear-ok", "/after-clear-err"} {
		if ok, _ := harContainsPath(pastDoc, wantPath); !ok {
			t.Errorf("past capture HAR missing %s (raw -w log should preserve pre-clear & post-clear flows)", wantPath)
		}
	}

	stoppedRes, err := exportCurrentFlowsWithClient(ctx, webClient, false, "", logsDir, exportsDir)
	if err != nil {
		t.Fatalf("stopped latest capture HAR export failed: %v", err)
	}
	if stoppedRes.Source != "latest-file" {
		t.Errorf("expected source=latest-file, got %q", stoppedRes.Source)
	}

	// 7. Verify diagnostics.log captured full trail of har actions
	diagData, err := os.ReadFile(diagPath)
	if err != nil {
		t.Fatalf("read diagnostics.log: %v", err)
	}
	diag := string(diagData)
	expectedSubstrings := []string{
		"[INFO] [har] clearing live mitmweb flows",
		"[INFO] [har] cleared live mitmweb flows",
		"[INFO] [har] live HAR export skipped: 0 flows",
		"[INFO] [har] exported live HAR",
		"[WARN] [har] live mitmweb /flows/dump failed",
		"[INFO] [har] exported fallback HAR",
		"[INFO] [har] exported past capture HAR",
		"[INFO] [har] exported latest capture HAR",
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(diag, want) {
			t.Errorf("diagnostics.log missing %q\nfull diagnostics.log:\n%s", want, diag)
		}
	}
}
