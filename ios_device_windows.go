//go:build windows

package main

func startIOSDevicePoller() {}

func stopIOSDevicePoller() {}

func triggerIOSDeviceRefresh() {}

func getCachedPhysicalIOSDevices() ([]PhysicalIOSDevice, bool, string) {
	return nil, false, ""
}
