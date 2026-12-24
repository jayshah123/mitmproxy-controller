//go:build windows

package main

import "fmt"

func startIOSDevicePoller() {}

func stopIOSDevicePoller() {}

func triggerIOSDeviceRefresh() {}

func getCachedPhysicalIOSDevices() ([]PhysicalIOSDevice, bool, string) {
	return nil, false, ""
}

func isKnownConnectedPhysicalIOS(deviceID string) (PhysicalIOSDevice, bool) {
	return PhysicalIOSDevice{}, false
}

func openSetupURLOnIOSDevice(deviceID, setupURL string) (string, error) {
	return "", fmt.Errorf("direct USB iPhone launch requires macOS Xcode devicectl")
}
