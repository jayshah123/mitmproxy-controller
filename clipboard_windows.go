//go:build windows

package main

import (
	"os/exec"
	"strings"
)

func copyToClipboard(text string) error {
	cmd := exec.Command("clip")
	hideCmdWindow(cmd)
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
