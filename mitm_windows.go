//go:build windows

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	winProcessQueryLimitedInformation = 0x1000
	winStillActiveExitCode            = 259
	winCtrlBreakEvent                 = 1
)

var (
	winKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetExitCodeProcess       = winKernel32.NewProc("GetExitCodeProcess")
	procGenerateConsoleCtrlEvent = winKernel32.NewProc("GenerateConsoleCtrlEvent")
)

func configureMitmCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
}

func isProcessAlive(p *os.Process) bool {
	if p == nil || p.Pid <= 0 {
		return false
	}
	h, err := syscall.OpenProcess(winProcessQueryLimitedInformation, false, uint32(p.Pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)

	var exitCode uint32
	r1, _, _ := procGetExitCodeProcess.Call(uintptr(h), uintptr(unsafe.Pointer(&exitCode)))
	return r1 != 0 && exitCode == winStillActiveExitCode
}

func terminateProcessGracefully(p *os.Process, timeout time.Duration) error {
	if p == nil {
		return nil
	}
	if !isProcessAlive(p) {
		return nil
	}

	// Try sending CTRL_BREAK_EVENT to the child's dedicated process group first so
	// mitmproxy can flush and close its `-w` flow file cleanly before exiting.
	if p.Pid > 0 {
		r1, _, _ := procGenerateConsoleCtrlEvent.Call(uintptr(winCtrlBreakEvent), uintptr(uint32(p.Pid)))
		if r1 != 0 {
			deadline := time.Now().Add(timeout)
			for time.Now().Before(deadline) {
				if !isProcessAlive(p) {
					return nil
				}
				time.Sleep(50 * time.Millisecond)
			}
			logDiagWarn("mitm", "mitmproxy did not exit within %s after CTRL_BREAK; terminating process", timeout)
		}
	}

	if err := p.Kill(); err != nil && isProcessAlive(p) {
		return err
	}
	// Wait briefly for the OS to terminate the process and release listening sockets.
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !isProcessAlive(p) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

func killExistingMitmproxy() bool {
	killed := false
	processes := []string{"mitmdump.exe", "mitmproxy.exe", "mitmweb.exe"}

	for _, proc := range processes {
		listCmd := exec.Command("tasklist", "/FI", "IMAGENAME eq "+proc, "/FO", "CSV", "/NH")
		hideCmdWindow(listCmd)
		out, err := listCmd.Output()
		if err != nil {
			continue
		}
		if strings.Contains(strings.ToLower(string(out)), strings.ToLower(proc)) {
			killCmd := exec.Command("taskkill", "/F", "/IM", proc)
			hideCmdWindow(killCmd)
			_ = killCmd.Run()
			killed = true
		}
	}

	return killed
}

func detectExternalMitmweb() (mitmWebConfig, bool) {
	listCmd := exec.Command("tasklist", "/FI", "IMAGENAME eq mitmweb.exe", "/FO", "CSV", "/NH")
	hideCmdWindow(listCmd)
	out, err := listCmd.Output()
	if err != nil {
		return mitmWebConfig{}, false
	}
	if strings.Contains(strings.ToLower(string(out)), "mitmweb.exe") {
		return mitmWebConfig{Host: proxyHost, Port: webUIPort, Password: ""}, true
	}
	return mitmWebConfig{}, false
}

func checkExistingMitmproxy() bool {
	processes := []string{"mitmdump.exe", "mitmproxy.exe", "mitmweb.exe"}

	for _, proc := range processes {
		listCmd := exec.Command("tasklist", "/FI", "IMAGENAME eq "+proc, "/FO", "CSV", "/NH")
		hideCmdWindow(listCmd)
		out, _ := listCmd.Output()
		if strings.Contains(strings.ToLower(string(out)), strings.ToLower(proc)) {
			return true
		}
	}

	return false
}
