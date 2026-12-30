//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func configureMitmCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func isProcessAlive(p *os.Process) bool {
	return p.Signal(syscall.Signal(0)) == nil
}

func terminateProcessGracefully(p *os.Process, timeout time.Duration) error {
	if err := p.Signal(syscall.SIGINT); err != nil {
		if !isProcessAlive(p) {
			return nil
		}
		return p.Kill()
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !isProcessAlive(p) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	logDiagWarn("mitm", "mitmproxy did not exit within %s after SIGINT; sending SIGKILL", timeout)
	return p.Kill()
}

func isMitmBinaryName(token string) bool {
	base := strings.ToLower(filepath.Base(strings.Trim(strings.TrimSpace(token), `"'`)))
	return base == "mitmdump" || base == "mitmproxy" || base == "mitmweb"
}

func isMitmwebBinaryName(token string) bool {
	base := strings.ToLower(filepath.Base(strings.Trim(strings.TrimSpace(token), `"'`)))
	return base == "mitmweb"
}

func isPythonInterpreterName(token string) bool {
	base := strings.ToLower(filepath.Base(strings.Trim(strings.TrimSpace(token), `"'`)))
	if base == "python" || base == "python3" || base == "python2" {
		return true
	}
	return strings.HasPrefix(base, "python3.") || strings.HasPrefix(base, "python2.")
}

func isMitmProcessCommandLine(argsLine string) bool {
	trimmed := strings.TrimSpace(argsLine)
	if trimmed == "" {
		return false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}

	// Never treat one-shot offline commands (`mitmdump --no-server ...`) as a live proxy.
	for _, f := range fields[1:] {
		if f == "--no-server" {
			return false
		}
	}

	// Case 1: direct executable (e.g. /opt/homebrew/bin/mitmweb or mitmdump).
	if isMitmBinaryName(fields[0]) {
		return true
	}

	// Case 2: path containing spaces before first flag (e.g. /Users/John Doe/venv/bin/mitmweb --set ...).
	if idx := strings.Index(trimmed, " -"); idx > 0 {
		if isMitmBinaryName(trimmed[:idx]) {
			return true
		}
	} else if isMitmBinaryName(trimmed) {
		return true
	}

	// Case 3: Python interpreter launching mitmproxy/mitmweb/mitmdump script or module.
	if isPythonInterpreterName(fields[0]) {
		for i := 1; i < len(fields); i++ {
			arg := fields[i]
			if arg == "-m" && i+1 < len(fields) {
				mod := strings.ToLower(fields[i+1])
				return mod == "mitmproxy" || strings.HasPrefix(mod, "mitmproxy.tools.")
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			return isMitmBinaryName(arg)
		}
	}

	return false
}

// parseExternalMitmproxyPIDs parses `ps -axo pid=,args=` output and returns PIDs of
// genuine mitmdump/mitmproxy/mitmweb server processes, excluding selfPID (e.g.
// mitmproxy-controller) and transient `--no-server` invocations.
func parseExternalMitmproxyPIDs(psOutput string, selfPID int) []int {
	var pids []int
	for _, rawLine := range strings.Split(psOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:sep]))
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		argsLine := strings.TrimSpace(line[sep+1:])
		if isMitmProcessCommandLine(argsLine) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func findExternalMitmproxyPIDs() []int {
	out, err := exec.Command("ps", "-axo", "pid=,args=").Output()
	if err != nil {
		return nil
	}
	return parseExternalMitmproxyPIDs(string(out), os.Getpid())
}

func killExistingMitmproxy() bool {
	pids := findExternalMitmproxyPIDs()
	if len(pids) == 0 {
		return false
	}

	killed := false
	for _, pid := range pids {
		if p, err := os.FindProcess(pid); err == nil {
			_ = terminateProcessGracefully(p, 2*time.Second)
			killed = true
		}
	}
	return killed
}

func isMitmwebCommandLine(argsLine string) bool {
	trimmed := strings.TrimSpace(argsLine)
	if trimmed == "" {
		return false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}

	for _, f := range fields[1:] {
		if f == "--no-server" {
			return false
		}
	}

	if isMitmwebBinaryName(fields[0]) {
		return true
	}

	if idx := strings.Index(trimmed, " -"); idx > 0 {
		if isMitmwebBinaryName(trimmed[:idx]) {
			return true
		}
	} else if isMitmwebBinaryName(trimmed) {
		return true
	}

	if isPythonInterpreterName(fields[0]) {
		for i := 1; i < len(fields); i++ {
			arg := fields[i]
			if arg == "-m" && i+1 < len(fields) {
				mod := strings.ToLower(fields[i+1])
				return mod == "mitmproxy.tools.web"
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			return isMitmwebBinaryName(arg)
		}
	}

	return false
}

func parseMitmwebArgsConfig(argsLine string) mitmWebConfig {
	cfg := mitmWebConfig{
		Host: proxyHost,
		Port: "8081", // Upstream mitmweb default when no port flag is passed.
	}
	applySet := func(kv string) {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return
		}
		key := strings.ToLower(strings.TrimSpace(kv[:eq]))
		val := strings.TrimSpace(kv[eq+1:])
		switch key {
		case "web_host":
			if val != "" {
				cfg.Host = val
			}
		case "web_port":
			if val != "" {
				cfg.Port = val
			}
		case "web_password":
			cfg.Password = val
		}
	}

	fields := strings.Fields(strings.TrimSpace(argsLine))
	for i := 1; i < len(fields); i++ {
		arg := fields[i]
		switch {
		case arg == "--set" && i+1 < len(fields):
			i++
			applySet(fields[i])
		case strings.HasPrefix(arg, "--set="):
			applySet(strings.TrimPrefix(arg, "--set="))
		case arg == "--web-host" && i+1 < len(fields):
			i++
			if val := strings.TrimSpace(fields[i]); val != "" {
				cfg.Host = val
			}
		case strings.HasPrefix(arg, "--web-host="):
			if val := strings.TrimSpace(strings.TrimPrefix(arg, "--web-host=")); val != "" {
				cfg.Host = val
			}
		case arg == "--web-port" && i+1 < len(fields):
			i++
			if val := strings.TrimSpace(fields[i]); val != "" {
				cfg.Port = val
			}
		case strings.HasPrefix(arg, "--web-port="):
			if val := strings.TrimSpace(strings.TrimPrefix(arg, "--web-port=")); val != "" {
				cfg.Port = val
			}
		}
	}
	return cfg
}

// parseExternalMitmwebConfig scans `ps -axo pid=,args=` output for running mitmweb
// processes, preferring one listening on the controller's default webUIPort (8898).
func parseExternalMitmwebConfig(psOutput string, selfPID int) (mitmWebConfig, bool) {
	var (
		firstCfg mitmWebConfig
		foundAny bool
	)
	for _, rawLine := range strings.Split(psOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:sep]))
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		argsLine := strings.TrimSpace(line[sep+1:])
		if !isMitmwebCommandLine(argsLine) {
			continue
		}
		cfg := parseMitmwebArgsConfig(argsLine)
		if cfg.Port == webUIPort {
			return cfg, true
		}
		if !foundAny {
			firstCfg = cfg
			foundAny = true
		}
	}
	return firstCfg, foundAny
}

func detectExternalMitmweb() (mitmWebConfig, bool) {
	out, err := exec.Command("ps", "-axo", "pid=,args=").Output()
	if err != nil {
		return mitmWebConfig{}, false
	}
	return parseExternalMitmwebConfig(string(out), os.Getpid())
}

func checkExistingMitmproxy() bool {
	return len(findExternalMitmproxyPIDs()) > 0
}
