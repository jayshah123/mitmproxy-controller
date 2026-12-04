package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	diagnosticsLogFilename = "diagnostics.log"
	maxDiagnosticsLogBytes = 2 * 1024 * 1024 // 2 MiB before rotating to diagnostics.log.1
)

type diagLogger struct {
	mu       sync.Mutex
	pathFn   func() string
	maxBytes int64
	seenOnce map[string]string // key -> last logged message (deduplicates polling warnings)
}

var appDiagLogger = &diagLogger{
	pathFn:   defaultDiagnosticsLogPath,
	maxBytes: maxDiagnosticsLogBytes,
	seenOnce: map[string]string{},
}

func defaultDiagnosticsLogPath() string {
	return filepath.Join(getControllerDataDirectory(), diagnosticsLogFilename)
}

func getDiagnosticsLogPath() string {
	appDiagLogger.mu.Lock()
	fn := appDiagLogger.pathFn
	appDiagLogger.mu.Unlock()
	return fn()
}

func ensureDiagnosticsLogExists() (string, error) {
	logPath := getDiagnosticsLogPath()
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return logPath, nil
}

func (l *diagLogger) write(level, component, message string) {
	cleanMsg := strings.TrimSpace(strings.ReplaceAll(message, "\r\n", "\n"))
	cleanMsg = strings.ReplaceAll(cleanMsg, "\n", " | ")
	if cleanMsg == "" {
		return
	}

	line := fmt.Sprintf("%s [%s] [%s] %s\n",
		time.Now().Format(time.RFC3339),
		level,
		component,
		cleanMsg,
	)

	l.mu.Lock()
	defer l.mu.Unlock()

	logPath := l.pathFn()
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		return
	}

	if l.maxBytes > 0 {
		if info, err := os.Stat(logPath); err == nil && info.Size() >= l.maxBytes {
			backupPath := logPath + ".1"
			_ = os.Remove(backupPath)
			_ = os.Rename(logPath, backupPath)
		}
	}

	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func (l *diagLogger) writeOnce(key, level, component, message string) {
	cleanMsg := strings.TrimSpace(message)
	if cleanMsg == "" {
		return
	}

	l.mu.Lock()
	prev, ok := l.seenOnce[key]
	if ok && prev == cleanMsg {
		l.mu.Unlock()
		return
	}
	l.seenOnce[key] = cleanMsg
	l.mu.Unlock()

	l.write(level, component, cleanMsg)
}

func (l *diagLogger) clearOnce(key string) {
	l.mu.Lock()
	delete(l.seenOnce, key)
	l.mu.Unlock()
}

func logDiagInfo(component, format string, args ...any) {
	appDiagLogger.write("INFO", component, fmt.Sprintf(format, args...))
}

func logDiagWarn(component, format string, args ...any) {
	appDiagLogger.write("WARN", component, fmt.Sprintf(format, args...))
}

func logDiagError(component, format string, args ...any) {
	appDiagLogger.write("ERROR", component, fmt.Sprintf(format, args...))
}

func logDiagOnce(key, level, component, format string, args ...any) {
	appDiagLogger.writeOnce(key, level, component, fmt.Sprintf(format, args...))
}

func clearDiagOnce(key string) {
	appDiagLogger.clearOnce(key)
}

func isActionFailureMessage(msg string) bool {
	lower := strings.ToLower(strings.TrimSpace(msg))
	return strings.HasPrefix(lower, "failed") ||
		strings.HasPrefix(lower, "error") ||
		strings.HasPrefix(lower, "cannot") ||
		strings.HasPrefix(lower, "unable") ||
		strings.Contains(lower, "not found")
}

// logDiagActionMessage logs string-returning action results at ERROR level when
// they indicate a failure and INFO level otherwise.
func logDiagActionMessage(component, msg string) {
	if isActionFailureMessage(msg) {
		logDiagError(component, "%s", msg)
		return
	}
	logDiagInfo(component, "%s", msg)
}
