//go:build darwin

package main

import (
	"os"
	"os/exec"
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

func killExistingMitmproxy() bool {
	out, err := exec.Command("pgrep", "-f", "mitmdump|mitmproxy|mitmweb").Output()
	if err != nil {
		return false
	}

	pids := strings.Fields(string(out))
	killed := false
	for _, pidStr := range pids {
		pid, _ := strconv.Atoi(pidStr)
		if p, err := os.FindProcess(pid); err == nil {
			p.Kill()
			killed = true
		}
	}
	return killed
}

func checkExistingMitmproxy() bool {
	out, _ := exec.Command("pgrep", "-f", "mitmdump|mitmproxy|mitmweb").Output()
	return len(strings.TrimSpace(string(out))) > 0
}
