//go:build windows

package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

func openURL(targetURL string) error {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	hideCmdWindow(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

func revealInFileManager(path string) error {
	return exec.Command("explorer.exe", path).Start()
}

func openFile(path string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", path).Start()
}

func revealFileInFileManager(path string) error {
	return exec.Command("explorer.exe", "/select,"+path).Start()
}

// readHostFirewallStatus performs a read-only, non-interactive Windows Firewall profile check.
func readHostFirewallStatus(parent context.Context) (state string, detail string) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 1200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", "advfirewall", "show", "currentprofile", "state")
	hideCmdWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "unknown", "Unable to read Windows Firewall state"
	}
	lower := strings.ToLower(string(out))
	switch {
	case strings.Contains(lower, " on"):
		return "enabled", "Windows Defender Firewall enabled (allow inbound ports 8897 & 8899 on Private network)"
	case strings.Contains(lower, " off"):
		return "disabled", "Windows Defender Firewall disabled on current profile"
	default:
		return "unknown", "Windows Firewall state unavailable"
	}
}
