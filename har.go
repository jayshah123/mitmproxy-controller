package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	mitmwebHTTPTimeout = 15 * time.Second
	harConvertTimeout  = 2 * time.Minute
)

var (
	errNoFlowsToExport = errors.New("no flows to export")
	errMitmdumpMissing = errors.New("mitmdump not found in PATH")
)

// mitmwebClient talks to the local mitmweb HTTP interface controlled by this app.
type mitmwebClient struct {
	baseURL  string
	password string
	timeout  time.Duration
}

func defaultMitmwebClient() *mitmwebClient {
	return &mitmwebClient{
		baseURL:  fmt.Sprintf("http://%s:%s", proxyHost, webUIPort),
		password: getMitmWebPassword(),
		timeout:  mitmwebHTTPTimeout,
	}
}

func (c *mitmwebClient) authenticatedSession(ctx context.Context) (*http.Client, string, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, "", fmt.Errorf("create cookie jar: %w", err)
	}

	timeout := c.timeout
	if timeout <= 0 {
		timeout = mitmwebHTTPTimeout
	}
	httpClient := &http.Client{
		Jar:     jar,
		Timeout: timeout,
	}

	baseParsed, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, "", fmt.Errorf("parse mitmweb base URL: %w", err)
	}

	authURL := strings.TrimRight(c.baseURL, "/") + "/?token=" + url.QueryEscape(c.password)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("build mitmweb auth request: %w", err)
	}
	if c.password != "" {
		req.Header.Set("Authorization", "Bearer "+c.password)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		// Avoid leaking the ?token=<webPassword> query parameter from *url.Error into diagnostics.log.
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			return nil, "", fmt.Errorf("connect to mitmweb at %s: %w", c.baseURL, urlErr.Err)
		}
		return nil, "", fmt.Errorf("connect to mitmweb at %s: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("mitmweb auth returned HTTP %d", resp.StatusCode)
	}

	var xsrf string
	for _, ck := range jar.Cookies(baseParsed) {
		if ck.Name == "_xsrf" && ck.Value != "" {
			xsrf = ck.Value
			break
		}
	}
	if xsrf == "" {
		for _, ck := range resp.Cookies() {
			if ck.Name == "_xsrf" && ck.Value != "" {
				xsrf = ck.Value
				break
			}
		}
	}
	if xsrf == "" {
		// mitmweb 12.x validates Tornado's double-submit XSRF check on POST requests
		// even when GET /?token=... only sets the mitmproxy-auth-<port> cookie.
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", fmt.Errorf("generate xsrf token: %w", err)
		}
		xsrf = hex.EncodeToString(raw[:])
		jar.SetCookies(baseParsed, []*http.Cookie{{
			Name:  "_xsrf",
			Value: xsrf,
			Path:  "/",
		}})
	}

	return httpClient, xsrf, nil
}

// ClearFlows calls mitmweb's POST /clear endpoint to clear the live in-memory view.
func (c *mitmwebClient) ClearFlows(ctx context.Context) error {
	httpClient, xsrf, err := c.authenticatedSession(ctx)
	if err != nil {
		return err
	}

	origin := strings.TrimRight(c.baseURL, "/")
	endpoint := origin + "/clear"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build clear request: %w", err)
	}
	if c.password != "" {
		req.Header.Set("Authorization", "Bearer "+c.password)
	}
	if xsrf != "" {
		req.Header.Set("X-XSRFToken", xsrf)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", origin+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("POST /clear failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if detail != "" {
			return fmt.Errorf("mitmweb POST /clear returned HTTP %d: %s", resp.StatusCode, detail)
		}
		return fmt.Errorf("mitmweb POST /clear returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// DumpFlows calls mitmweb's GET /flows/dump endpoint to download the current live view in .mitm format.
func (c *mitmwebClient) DumpFlows(ctx context.Context) ([]byte, error) {
	httpClient, xsrf, err := c.authenticatedSession(ctx)
	if err != nil {
		return nil, err
	}

	origin := strings.TrimRight(c.baseURL, "/")
	endpoint := origin + "/flows/dump"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build dump request: %w", err)
	}
	if c.password != "" {
		req.Header.Set("Authorization", "Bearer "+c.password)
	}
	if xsrf != "" {
		req.Header.Set("X-XSRFToken", xsrf)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", origin+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET /flows/dump failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		detail := strings.TrimSpace(string(body))
		if detail != "" {
			return nil, fmt.Errorf("mitmweb GET /flows/dump returned HTTP %d: %s", resp.StatusCode, detail)
		}
		return nil, fmt.Errorf("mitmweb GET /flows/dump returned HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read /flows/dump response: %w", err)
	}
	return data, nil
}

// CaptureSession describes a saved .mitm flow log file in logsDir.
type CaptureSession struct {
	Path      string
	Filename  string
	ModTime   time.Time
	SizeBytes int64
	IsLive    bool
}

func listCaptureSessions(dir, activeLogPath string, mitmRunning bool, limit int) []CaptureSession {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	cleanActive := ""
	if mitmRunning && activeLogPath != "" {
		cleanActive = filepath.Clean(activeLogPath)
	}

	sessions := make([]CaptureSession, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".mitm") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		sessions = append(sessions, CaptureSession{
			Path:      fullPath,
			Filename:  entry.Name(),
			ModTime:   info.ModTime(),
			SizeBytes: info.Size(),
			IsLive:    cleanActive != "" && filepath.Clean(fullPath) == cleanActive,
		})
	}

	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].IsLive != sessions[j].IsLive {
			return sessions[i].IsLive
		}
		if !sessions[i].ModTime.Equal(sessions[j].ModTime) {
			return sessions[i].ModTime.After(sessions[j].ModTime)
		}
		return sessions[i].Filename > sessions[j].Filename
	})

	if limit > 0 && len(sessions) > limit {
		sessions = sessions[:limit]
	}
	return sessions
}

func latestNonEmptyCaptureSession(sessions []CaptureSession) (CaptureSession, bool) {
	for _, s := range sessions {
		if s.SizeBytes > 0 {
			return s, true
		}
	}
	return CaptureSession{}, false
}

func parseCaptureTimestamp(filename string, fallback time.Time) time.Time {
	base := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
	if strings.HasPrefix(base, "flows-") {
		raw := strings.TrimPrefix(base, "flows-")
		if parsed, err := time.ParseInLocation("20060102-150405", raw, time.Local); err == nil {
			return parsed
		}
	}
	return fallback
}

func formatCaptureSessionLabel(s CaptureSession, now time.Time) string {
	ts := parseCaptureTimestamp(s.Filename, s.ModTime)
	dateLabel := formatRelativeCaptureTime(ts, now)

	sizeLabel := "empty"
	if s.SizeBytes > 0 {
		sizeLabel = formatByteSize(s.SizeBytes)
	}

	label := fmt.Sprintf("%s (%s)", dateLabel, sizeLabel)
	if s.IsLive {
		label += " · Live"
	}
	return label
}

func formatRelativeCaptureTime(ts, now time.Time) string {
	tLocal := ts.In(now.Location())
	nLocal := now

	y1, m1, d1 := tLocal.Date()
	y2, m2, d2 := nLocal.Date()
	if y1 == y2 && m1 == m2 && d1 == d2 {
		return "Today " + tLocal.Format("15:04:05")
	}

	yesterday := nLocal.AddDate(0, 0, -1)
	yy, ym, yd := yesterday.Date()
	if y1 == yy && m1 == ym && d1 == yd {
		return "Yesterday " + tLocal.Format("15:04:05")
	}

	if y1 == y2 {
		return tLocal.Format("Jan 02 15:04:05")
	}
	return tLocal.Format("2006-01-02 15:04:05")
}

func formatByteSize(bytes int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case bytes >= gb:
		return fmt.Sprintf("%.1f GB", float64(bytes)/float64(gb))
	case bytes >= mb:
		return fmt.Sprintf("%.1f MB", float64(bytes)/float64(mb))
	case bytes >= kb:
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(kb))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

func getHarExportsDirectory() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		downloads := filepath.Join(home, "Downloads")
		if info, statErr := os.Stat(downloads); statErr == nil && info.IsDir() {
			return downloads
		}
	}
	return getLogsDirectory()
}

func nextAvailableHarPath(dir string, now time.Time) string {
	stem := fmt.Sprintf("mitmproxy-%s", now.Format("20060102-150405"))
	return nextAvailableFilePath(dir, stem, ".har")
}

func nextAvailableHarPathForCapture(dir, captureFilename string, now time.Time) string {
	base := strings.TrimSuffix(filepath.Base(captureFilename), filepath.Ext(captureFilename))
	if strings.HasPrefix(base, "flows-") {
		raw := strings.TrimPrefix(base, "flows-")
		if _, err := time.ParseInLocation("20060102-150405", raw, time.Local); err == nil {
			return nextAvailableFilePath(dir, "mitmproxy-"+raw, ".har")
		}
	}
	return nextAvailableHarPath(dir, now)
}

func nextAvailableFilePath(dir, stem, ext string) string {
	candidate := filepath.Join(dir, stem+ext)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	for i := 2; i < 1000; i++ {
		candidate = filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, time.Now().UnixNano(), ext))
}

func findMitmdumpBinary() string {
	path, err := exec.LookPath("mitmdump")
	if err != nil {
		return ""
	}
	return path
}

type harExportResult struct {
	OutputPath string
	Source     string // "live", "live-fallback", "latest-file", "past-file"
	SizeBytes  int64
	Elapsed    time.Duration
}

func convertMitmBytesToHar(ctx context.Context, mitmData []byte, outputPath string) (int64, error) {
	if len(mitmData) == 0 {
		return 0, errNoFlowsToExport
	}
	mitmdumpBin := findMitmdumpBinary()
	if mitmdumpBin == "" {
		return 0, errMitmdumpMissing
	}

	tmpFile, err := os.CreateTemp("", "mitmproxy-controller-dump-*.mitm")
	if err != nil {
		return 0, fmt.Errorf("create temporary dump file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(mitmData); err != nil {
		_ = tmpFile.Close()
		return 0, fmt.Errorf("write temporary dump file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, fmt.Errorf("close temporary dump file: %w", err)
	}

	return convertMitmSnapshotToHar(ctx, mitmdumpBin, tmpPath, outputPath)
}

func convertMitmFileToHar(ctx context.Context, sourceMitmPath, outputPath string) (int64, error) {
	info, err := os.Stat(sourceMitmPath)
	if err != nil {
		return 0, fmt.Errorf("stat capture file %q: %w", sourceMitmPath, err)
	}
	if info.Size() == 0 {
		return 0, errNoFlowsToExport
	}
	mitmdumpBin := findMitmdumpBinary()
	if mitmdumpBin == "" {
		return 0, errMitmdumpMissing
	}

	// Copy to a snapshot first so exporting an actively written -w file never collides with mitmproxy.
	src, err := os.Open(sourceMitmPath)
	if err != nil {
		return 0, fmt.Errorf("open capture file %q: %w", sourceMitmPath, err)
	}
	defer src.Close()

	tmpFile, err := os.CreateTemp("", "mitmproxy-controller-snap-*.mitm")
	if err != nil {
		return 0, fmt.Errorf("create temporary snapshot file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := io.Copy(tmpFile, src); err != nil {
		_ = tmpFile.Close()
		return 0, fmt.Errorf("copy capture snapshot: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, fmt.Errorf("close capture snapshot: %w", err)
	}

	return convertMitmSnapshotToHar(ctx, mitmdumpBin, tmpPath, outputPath)
}

func convertMitmSnapshotToHar(ctx context.Context, mitmdumpBin, snapshotPath, outputPath string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return 0, fmt.Errorf("create export directory: %w", err)
	}

	tmpOut := outputPath + ".tmp"
	_ = os.Remove(tmpOut)
	defer os.Remove(tmpOut)

	cmd := exec.CommandContext(
		ctx,
		mitmdumpBin,
		"--no-server",
		"-r", snapshotPath,
		"--set", "hardump="+tmpOut,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return 0, fmt.Errorf("mitmdump HAR conversion failed (%v): %s", err, detail)
		}
		return 0, fmt.Errorf("mitmdump HAR conversion failed: %w", err)
	}

	info, err := os.Stat(tmpOut)
	if err != nil {
		return 0, fmt.Errorf("HAR file was not created (mitmproxy >= 10.1 required): %w", err)
	}
	if info.Size() == 0 {
		return 0, errNoFlowsToExport
	}

	if err := os.Rename(tmpOut, outputPath); err != nil {
		return 0, fmt.Errorf("finalize HAR file %q: %w", outputPath, err)
	}
	return info.Size(), nil
}

func clearLiveFlowsWithClient(ctx context.Context, client *mitmwebClient) error {
	start := time.Now()
	logDiagInfo("har", "clearing live mitmweb flows via %s/clear", client.baseURL)
	if err := client.ClearFlows(ctx); err != nil {
		logDiagError("har", "clear live flows failed after %s: %v", time.Since(start).Round(time.Millisecond), err)
		return err
	}
	logDiagInfo("har", "cleared live mitmweb flows in %s (raw .mitm log preserved)", time.Since(start).Round(time.Millisecond))
	return nil
}

func exportCurrentFlowsWithClient(
	ctx context.Context,
	client *mitmwebClient,
	liveWebUI bool,
	activeLogPath string,
	logsDirectory string,
	exportsDir string,
) (harExportResult, error) {
	start := time.Now()
	now := time.Now()

	if liveWebUI && client != nil {
		logDiagInfo("har", "exporting live mitmweb flows via %s/flows/dump", client.baseURL)
		dumpBytes, err := client.DumpFlows(ctx)
		if err == nil {
			if len(dumpBytes) == 0 {
				logDiagInfo("har", "live HAR export skipped: 0 flows in current mitmweb view")
				return harExportResult{}, errNoFlowsToExport
			}
			outPath := nextAvailableHarPath(exportsDir, now)
			sizeBytes, convErr := convertMitmBytesToHar(ctx, dumpBytes, outPath)
			if convErr != nil {
				logDiagError("har", "live HAR conversion failed (dump=%d bytes): %v", len(dumpBytes), convErr)
				return harExportResult{}, convErr
			}
			res := harExportResult{
				OutputPath: outPath,
				Source:     "live",
				SizeBytes:  sizeBytes,
				Elapsed:    time.Since(start),
			}
			logDiagInfo("har", "exported live HAR to %q (%s, dump=%s, took=%s)",
				res.OutputPath, formatByteSize(res.SizeBytes), formatByteSize(int64(len(dumpBytes))), res.Elapsed.Round(time.Millisecond))
			return res, nil
		}

		// Resilient fallback: if mitmweb HTTP dump fails, fall back to the on-disk .mitm file.
		logDiagWarn("har", "live mitmweb /flows/dump failed (%v); falling back to on-disk .mitm capture", err)
		fallbackPath := pickLatestMitmPath(activeLogPath, logsDirectory, true)
		if fallbackPath == "" {
			logDiagError("har", "live fallback HAR export failed: no non-empty .mitm file found in %q", logsDirectory)
			return harExportResult{}, fmt.Errorf("mitmweb dump failed (%v) and no saved capture available", err)
		}
		outPath := nextAvailableHarPath(exportsDir, now)
		sizeBytes, convErr := convertMitmFileToHar(ctx, fallbackPath, outPath)
		if convErr != nil {
			logDiagError("har", "live fallback HAR conversion failed for %q: %v", fallbackPath, convErr)
			return harExportResult{}, convErr
		}
		res := harExportResult{
			OutputPath: outPath,
			Source:     "live-fallback",
			SizeBytes:  sizeBytes,
			Elapsed:    time.Since(start),
		}
		logDiagInfo("har", "exported fallback HAR from %q to %q (%s, took=%s)",
			fallbackPath, res.OutputPath, formatByteSize(res.SizeBytes), res.Elapsed.Round(time.Millisecond))
		return res, nil
	}

	latestPath := pickLatestMitmPath(activeLogPath, logsDirectory, false)
	if latestPath == "" {
		logDiagInfo("har", "latest capture HAR export skipped: no non-empty .mitm files in %q", logsDirectory)
		return harExportResult{}, errNoFlowsToExport
	}

	outPath := nextAvailableHarPathForCapture(exportsDir, filepath.Base(latestPath), now)
	logDiagInfo("har", "exporting latest saved capture %q to %q", latestPath, outPath)
	sizeBytes, err := convertMitmFileToHar(ctx, latestPath, outPath)
	if err != nil {
		logDiagError("har", "latest capture HAR export failed for %q: %v", latestPath, err)
		return harExportResult{}, err
	}
	res := harExportResult{
		OutputPath: outPath,
		Source:     "latest-file",
		SizeBytes:  sizeBytes,
		Elapsed:    time.Since(start),
	}
	logDiagInfo("har", "exported latest capture HAR from %q to %q (%s, took=%s)",
		latestPath, res.OutputPath, formatByteSize(res.SizeBytes), res.Elapsed.Round(time.Millisecond))
	return res, nil
}

func exportPastCaptureToHar(ctx context.Context, sourceMitmPath, exportsDir string) (harExportResult, error) {
	start := time.Now()
	now := time.Now()
	outPath := nextAvailableHarPathForCapture(exportsDir, filepath.Base(sourceMitmPath), now)
	logDiagInfo("har", "exporting past capture %q to %q", sourceMitmPath, outPath)

	sizeBytes, err := convertMitmFileToHar(ctx, sourceMitmPath, outPath)
	if err != nil {
		logDiagError("har", "past capture HAR export failed for %q: %v", sourceMitmPath, err)
		return harExportResult{}, err
	}
	res := harExportResult{
		OutputPath: outPath,
		Source:     "past-file",
		SizeBytes:  sizeBytes,
		Elapsed:    time.Since(start),
	}
	logDiagInfo("har", "exported past capture HAR from %q to %q (%s, took=%s)",
		sourceMitmPath, res.OutputPath, formatByteSize(res.SizeBytes), res.Elapsed.Round(time.Millisecond))
	return res, nil
}

func pickLatestMitmPath(activeLogPath, logsDirectory string, mitmRunning bool) string {
	if activeLogPath != "" {
		if info, err := os.Stat(activeLogPath); err == nil && info.Size() > 0 {
			return activeLogPath
		}
	}
	sessions := listCaptureSessions(logsDirectory, activeLogPath, mitmRunning, maxLogFiles)
	if latest, ok := latestNonEmptyCaptureSession(sessions); ok {
		return latest.Path
	}
	return ""
}
