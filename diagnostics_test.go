package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func newTestDiagLogger(t *testing.T, maxBytes int64) (*diagLogger, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "diagnostics.log")
	return &diagLogger{
		pathFn:   func() string { return logPath },
		maxBytes: maxBytes,
		seenOnce: map[string]string{},
	}, logPath
}

func TestDiagLoggerWriteAndSanitize(t *testing.T) {
	logger, logPath := newTestDiagLogger(t, maxDiagnosticsLogBytes)

	logger.write("ERROR", "emulator", "line one\nline two\r\n")
	logger.write("INFO", "app", "   ") // blank should be ignored

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read diagnostics log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d: %q", len(lines), string(data))
	}
	if !strings.Contains(lines[0], "[ERROR] [emulator] line one | line two") {
		t.Errorf("unexpected log line: %q", lines[0])
	}
}

func TestDiagLoggerWriteOnceDeduplicatesAndClears(t *testing.T) {
	logger, logPath := newTestDiagLogger(t, maxDiagnosticsLogBytes)

	logger.writeOnce("k1", "WARN", "emulator", "same warning")
	logger.writeOnce("k1", "WARN", "emulator", "same warning")
	logger.writeOnce("k1", "WARN", "emulator", "updated warning")
	logger.clearOnce("k1")
	logger.writeOnce("k1", "WARN", "emulator", "updated warning")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read diagnostics log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines (initial, changed, after clear), got %d:\n%s", len(lines), string(data))
	}
}

func TestDiagLoggerRotatesOnMaxBytes(t *testing.T) {
	logger, logPath := newTestDiagLogger(t, 80)

	logger.write("INFO", "app", "first entry that is long enough to exceed eighty bytes when timestamped")
	logger.write("WARN", "app", "second entry triggers rotation before write")

	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup %s.1 to exist: %v", logPath, err)
	}
	current, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read current log: %v", err)
	}
	if !strings.Contains(string(current), "second entry triggers rotation") {
		t.Errorf("current log missing post-rotation entry: %q", string(current))
	}
	backup, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("read backup log: %v", err)
	}
	if !strings.Contains(string(backup), "first entry") {
		t.Errorf("backup log missing pre-rotation entry: %q", string(backup))
	}
}

func TestLogDiagActionMessageClassification(t *testing.T) {
	origPathFn := appDiagLogger.pathFn
	logPath := filepath.Join(t.TempDir(), "diagnostics.log")
	appDiagLogger.mu.Lock()
	appDiagLogger.pathFn = func() string { return logPath }
	appDiagLogger.mu.Unlock()
	t.Cleanup(func() {
		appDiagLogger.mu.Lock()
		appDiagLogger.pathFn = origPathFn
		appDiagLogger.mu.Unlock()
	})

	logDiagActionMessage("proxy", "Proxy enabled")
	logDiagActionMessage("proxy", "Failed to enable proxy: exit status 1")
	logDiagActionMessage("cert", "CA cert not found. Start mitmproxy first to generate it.")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "[INFO] [proxy] Proxy enabled") {
		t.Errorf("expected INFO for success, got:\n%s", content)
	}
	if !strings.Contains(content, "[ERROR] [proxy] Failed to enable proxy") {
		t.Errorf("expected ERROR for Failed message, got:\n%s", content)
	}
	if !strings.Contains(content, "[ERROR] [cert] CA cert not found") {
		t.Errorf("expected ERROR for not found message, got:\n%s", content)
	}
}
