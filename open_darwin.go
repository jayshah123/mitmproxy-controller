//go:build darwin

package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

func openURL(url string) error {
	return exec.Command("open", url).Start()
}

func revealInFileManager(path string) error {
	return exec.Command("open", path).Start()
}

func openFile(path string) error {
	return exec.Command("open", path).Start()
}

func revealFileInFileManager(path string) error {
	return exec.Command("open", "-R", path).Start()
}

// readHostFirewallStatus performs a read-only, non-interactive macOS Application Firewall check.
func readHostFirewallStatus(parent context.Context) (state string, detail string) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 1200*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate").CombinedOutput()
	text := strings.TrimSpace(string(out))
	lower := strings.ToLower(text)
	if err != nil {
		return "unknown", "Unable to read macOS Firewall state"
	}
	switch {
	case strings.Contains(lower, "enabled"):
		return "enabled", "macOS Firewall enabled (ensure mitmproxy-controller & mitmproxy are allowed for incoming connections)"
	case strings.Contains(lower, "disabled"):
		return "disabled", "macOS Firewall disabled"
	default:
		return "unknown", text
	}
}
