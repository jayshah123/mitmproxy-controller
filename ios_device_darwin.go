//go:build darwin

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	iosPollInterval  = 20 * time.Second
	devicectlTimeout = 6 * time.Second
)

var appIOSDevicePoller = newAsyncPoller()

func startIOSDevicePoller() {
	appIOSDevicePoller.Start(iosPollInterval, true, refreshPhysicalIOSDevicesWithContext)
}

func stopIOSDevicePoller() {
	appIOSDevicePoller.Stop()
}

func triggerIOSDeviceRefresh() {
	appIOSDevicePoller.Trigger()
}

func getCachedPhysicalIOSDevices() ([]PhysicalIOSDevice, bool, string) {
	return appDeviceRegistry.GetIOSDevices()
}

// runDevicectlJSON writes devicectl's JSON output to a temporary file (which works
// across Xcode 15, 16, 26, and 27+ even where `--json-output -` is unsupported).
func runDevicectlJSON(ctx context.Context, args ...string) ([]byte, error) {
	tmpFile, err := os.CreateTemp("", "mitmcontroller-devicectl-*.json")
	if err != nil {
		return nil, fmt.Errorf("create devicectl temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	fullArgs := append([]string{"devicectl"}, args...)
	fullArgs = append(fullArgs, "--json-output", tmpPath)

	cmd := exec.CommandContext(ctx, "xcrun", fullArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	data, readErr := os.ReadFile(tmpPath)
	if readErr == nil && len(bytes.TrimSpace(data)) > 0 {
		return data, nil
	}
	if runErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("%v: %s", runErr, detail)
		}
		return nil, runErr
	}
	return nil, fmt.Errorf("devicectl produced empty JSON output")
}

func refreshPhysicalIOSDevices() {
	refreshPhysicalIOSDevicesWithContext(context.Background(), 0)
}

func refreshPhysicalIOSDevicesWithContext(parent context.Context, pollerGen uint64) {
	if parent == nil {
		parent = context.Background()
	}
	commit := func(devices []PhysicalIOSDevice, avail bool, lastErr string) {
		if !appIOSDevicePoller.IsCurrentGen(pollerGen) {
			return
		}
		appDeviceRegistry.UpdateIOSDevices(devices, avail, lastErr)
	}

	if _, err := exec.LookPath("xcrun"); err != nil {
		commit(nil, false, "xcrun not found (install Xcode for USB iPhone detection)")
		return
	}

	ctx, cancel := context.WithTimeout(parent, devicectlTimeout)
	defer cancel()

	out, err := runDevicectlJSON(ctx, "list", "devices")
	if parent.Err() != nil {
		return
	}
	if err != nil {
		msg := fmt.Sprintf("devicectl list devices failed: %v", err)
		logDiagOnce("ios-devicectl-error", "WARN", "ios", "%s", msg)
		commit(nil, false, msg)
		return
	}

	devices, parseErr := parseDevicectlDevicesJSON(out)
	if parseErr != nil {
		logDiagOnce("ios-devicectl-parse", "WARN", "ios", "%v", parseErr)
		commit(nil, false, parseErr.Error())
		return
	}
	clearDiagOnce("ios-devicectl-error")
	clearDiagOnce("ios-devicectl-parse")

	// Query installed configuration profiles in parallel only for devices exposing the
	// configurationprofiles CoreDevice capability so multi-device refreshes stay bounded to ~6s.
	var wg sync.WaitGroup
	for i := range devices {
		if !devices[i].SupportsProfileQuery {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pCtx, pCancel := context.WithTimeout(parent, devicectlTimeout)
			defer pCancel()
			installed, profileName, pErr := queryIOSDeviceMitmCAProfile(pCtx, devices[idx].Identifier)
			if pErr != nil {
				devices[idx].CAProfileChecked = false
				devices[idx].CAProfileErr = pErr.Error()
				logDiagOnce("ios-profile-err-"+devices[idx].Identifier, "WARN", "ios", "CA profile check failed for %s: %s", devices[idx].Name, pErr.Error())
				return
			}
			clearDiagOnce("ios-profile-err-" + devices[idx].Identifier)
			devices[idx].CAProfileChecked = true
			devices[idx].CAProfileInstalled = installed
			devices[idx].CAProfileName = profileName
		}(i)
	}
	wg.Wait()
	if parent.Err() != nil {
		return
	}

	if len(devices) > 0 {
		parts := make([]string, 0, len(devices))
		for _, d := range devices {
			caState := "unavailable"
			if d.CAProfileChecked {
				if d.CAProfileInstalled {
					caState = "installed"
				} else {
					caState = "not_installed"
				}
			} else if d.CAProfileErr != "" {
				caState = "check_error"
			}
			parts = append(parts, fmt.Sprintf("%s [%s %s, %s, ca_profile=%s]", d.Name, d.Platform, d.OSVersion, d.Transport, caState))
		}
		logDiagOnce("ios-physical-devices", "INFO", "ios", "connected physical iOS device(s): %s", strings.Join(parts, "; "))
	} else {
		clearDiagOnce("ios-physical-devices")
	}

	commit(devices, true, "")
}

func queryIOSDeviceMitmCAProfile(ctx context.Context, deviceID string) (bool, string, error) {
	if deviceID == "" || strings.HasPrefix(deviceID, "-") {
		return false, "", fmt.Errorf("invalid device identifier")
	}
	out, err := runDevicectlJSON(ctx, "device", "profile", "list",
		"--type", "configuration",
		"--device="+deviceID,
	)
	if err != nil {
		return false, "", fmt.Errorf("profile list unavailable: %s", strings.TrimSpace(err.Error()))
	}
	return parseDevicectlProfilesJSON(out)
}

func isKnownConnectedPhysicalIOS(deviceID string) (PhysicalIOSDevice, bool) {
	if deviceID == "" || strings.HasPrefix(deviceID, "-") {
		return PhysicalIOSDevice{}, false
	}
	devs, _, _ := appDeviceRegistry.GetIOSDevices()
	for _, d := range devs {
		if d.Identifier == deviceID && d.Connected {
			return d, true
		}
	}
	return PhysicalIOSDevice{}, false
}

// openSetupURLOnIOSDevice asks MobileSafari on a paired physical iPhone/iPad to open
// our local setup URL via CoreDevice (xcrun devicectl device process launch --payload-url).
func openSetupURLOnIOSDevice(deviceID, setupURL string) (string, error) {
	dev, ok := isKnownConnectedPhysicalIOS(deviceID)
	if !ok {
		return "", fmt.Errorf("iOS device %q is not connected", deviceID)
	}
	if !isSafeLocalSetupURL(setupURL) {
		return "", fmt.Errorf("invalid local setup URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := runDevicectlJSON(ctx, "device", "process", "launch",
		"--device="+deviceID,
		"--payload-url="+setupURL,
		"com.apple.mobilesafari",
	)
	if err != nil {
		return "", fmt.Errorf("failed to open Safari on %s (unlock iPhone and try again): %v", dev.Name, err)
	}
	if strings.Contains(string(out), `"outcome"`) && !strings.Contains(string(out), `"success"`) {
		return "", fmt.Errorf("iPhone %s rejected Safari launch (unlock iPhone and try again)", dev.Name)
	}
	return fmt.Sprintf("Opened setup page in Safari on %s — confirm iPhone Wi-Fi is on the same network", dev.Name), nil
}
