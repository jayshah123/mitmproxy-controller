//go:build darwin

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func openURL(targetURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "open", targetURL).CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("open URL failed: %s (%w)", detail, err)
		}
		return fmt.Errorf("open URL failed: %w", err)
	}
	return nil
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
