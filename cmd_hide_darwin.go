//go:build darwin

package main

import "os/exec"

func hideCmdWindow(_ *exec.Cmd) {}
