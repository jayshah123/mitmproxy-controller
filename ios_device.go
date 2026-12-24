package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const devicectlConfigProfilesCapability = "com.apple.coredevice.feature.configurationprofiles"

// PhysicalIOSDevice describes a connected/paired physical iOS/iPadOS device discovered via CoreDevice (devicectl).
type PhysicalIOSDevice struct {
	Identifier           string `json:"identifier"`
	UDID                 string `json:"udid"`
	Name                 string `json:"name"`
	Model                string `json:"model,omitempty"`
	OSVersion            string `json:"os_version,omitempty"`
	Platform             string `json:"platform,omitempty"`
	Transport            string `json:"transport,omitempty"` // "wired" or "localNetwork"
	TunnelState          string `json:"tunnel_state,omitempty"`
	Connected            bool   `json:"connected"`
	SupportsProfileQuery bool   `json:"supports_profile_query"`
	CAProfileChecked     bool   `json:"ca_profile_checked"`
	CAProfileInstalled   bool   `json:"ca_profile_installed"`
	CAProfileName        string `json:"ca_profile_name,omitempty"`
	CAProfileErr         string `json:"ca_profile_err,omitempty"`
}

func (d PhysicalIOSDevice) DisplayName() string {
	name := strings.TrimSpace(d.Name)
	if name == "" {
		name = d.Model
	}
	if name == "" {
		name = d.UDID
	}
	if name == "" {
		name = d.Identifier
	}

	var meta []string
	if d.OSVersion != "" {
		plat := d.Platform
		if plat == "" {
			plat = "iOS"
		}
		meta = append(meta, plat+" "+d.OSVersion)
	}
	switch d.Transport {
	case "wired":
		meta = append(meta, "USB")
	case "localNetwork":
		meta = append(meta, "Wi-Fi")
	}
	if len(meta) == 0 {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, strings.Join(meta, " · "))
}

func (d PhysicalIOSDevice) CAStatusSummary() string {
	switch {
	case d.CAProfileChecked && d.CAProfileInstalled:
		return "CA Profile: ✓ Installed (confirm Full Trust in iOS Settings)"
	case d.CAProfileChecked:
		return "CA Profile: ✗ Not installed"
	case !d.SupportsProfileQuery:
		return "CA Profile: Connect USB or verify via QR Setup"
	case d.CAProfileErr != "":
		return "CA Profile: Unavailable (unlock & trust computer)"
	default:
		return "CA Profile: Checking via devicectl…"
	}
}

// parseDevicectlDevicesJSON parses `xcrun devicectl list devices --json-output` output,
// supporting both legacy (`deviceProperties`, `hardwareProperties`, `connectionProperties`)
// and Xcode 26/27+ unified (`properties.{state,software,hardware,connection}`) JSON schemas.
func parseDevicectlDevicesJSON(data []byte) ([]PhysicalIOSDevice, error) {
	var raw struct {
		Error *struct {
			Domain string `json:"domain"`
		} `json:"error"`
		Result struct {
			Devices []map[string]any `json:"devices"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse devicectl devices JSON: %w", err)
	}
	if raw.Error != nil && len(raw.Result.Devices) == 0 {
		return nil, fmt.Errorf("devicectl returned error (%s)", raw.Error.Domain)
	}

	var devices []PhysicalIOSDevice
	for _, entry := range raw.Result.Devices {
		id := jsonString(entry, "identifier")

		devProps := firstMap(entry, "deviceProperties", "properties.device")
		stateProps := firstMap(entry, "properties.state")
		swProps := firstMap(entry, "properties.software")
		hwProps := firstMap(entry, "properties.hardware", "hardwareProperties")
		connProps := firstMap(entry, "properties.connection", "connectionProperties")

		platform := firstNonEmpty(jsonString(hwProps, "osPlatform"), jsonString(hwProps, "platform"))
		reality := strings.ToLower(jsonString(hwProps, "reality"))
		fidelity := strings.ToLower(jsonString(hwProps, "fidelity"))
		provider := strings.ToLower(firstNonEmpty(jsonString(devProps, "provider"), jsonString(stateProps, "provider")))
		transport := jsonString(connProps, "transportType")
		tunnelState := strings.ToLower(firstNonEmpty(jsonString(connProps, "tunnelState"), jsonString(connProps, "state")))
		pairingState := strings.ToLower(jsonString(connProps, "pairingState"))
		bootState := strings.ToLower(firstNonEmpty(jsonString(stateProps, "bootState"), jsonString(devProps, "bootState")))

		// Only include physical iOS / iPadOS devices (exclude macOS hosts and simulators).
		platLower := strings.ToLower(platform)
		if platLower != "ios" && platLower != "ipados" {
			continue
		}
		if reality == "virtual" || fidelity == "simulated" || transport == "sameMachine" || strings.Contains(provider, "coresimulator") {
			continue
		}

		// Include wired USB devices, live CoreDevice tunnels, or actively booted & paired
		// Wi-Fi devices (Xcode 26/27 shows available paired Wi-Fi iPhones as booted + paired
		// even when the developer tunnel is on-demand / disconnected).
		connected := transport == "wired" ||
			tunnelState == "connected" ||
			(transport == "localNetwork" && pairingState == "paired" && bootState == "booted")
		if !connected {
			continue
		}
		if pairingState == "unpaired" && transport != "wired" {
			continue
		}

		udid := jsonString(hwProps, "udid")
		if id == "" {
			id = udid
		}
		if id == "" {
			continue
		}

		name := firstNonEmpty(jsonString(stateProps, "name"), jsonString(devProps, "name"))
		osVer := jsonString(devProps, "osVersionNumber")
		if osVer == "" && swProps != nil {
			if vMap := firstMap(swProps, "osVersionNumber"); vMap != nil {
				osVer = jsonString(vMap, "stringValue")
			} else {
				osVer = jsonString(swProps, "osVersionNumber")
			}
		}
		model := firstNonEmpty(jsonString(hwProps, "marketingName"), jsonString(hwProps, "productType"))
		supportsProfiles := hasDevicectlCapability(entry, devicectlConfigProfilesCapability)

		devices = append(devices, PhysicalIOSDevice{
			Identifier:           id,
			UDID:                 udid,
			Name:                 name,
			Model:                model,
			OSVersion:            osVer,
			Platform:             platform,
			Transport:            transport,
			TunnelState:          tunnelState,
			Connected:            true,
			SupportsProfileQuery: supportsProfiles,
		})
	}

	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Transport != devices[j].Transport {
			return devices[i].Transport == "wired"
		}
		if devices[i].Name != devices[j].Name {
			return devices[i].Name < devices[j].Name
		}
		return devices[i].Identifier < devices[j].Identifier
	})

	return devices, nil
}

func hasDevicectlCapability(entry map[string]any, featureID string) bool {
	caps, ok := entry["capabilities"].([]any)
	if !ok {
		return false
	}
	for _, item := range caps {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strings.EqualFold(jsonString(m, "featureIdentifier"), featureID) {
			return true
		}
	}
	return false
}

// parseDevicectlProfilesJSON parses `xcrun devicectl device profile list --type configuration`
// and reports whether a mitmproxy CA configuration profile is currently installed.
func parseDevicectlProfilesJSON(data []byte) (installed bool, profileName string, err error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return false, "", fmt.Errorf("parse devicectl profiles JSON: %w", err)
	}
	if errVal, hasErr := raw["error"]; hasErr && errVal != nil {
		return false, "", fmt.Errorf("devicectl profile list returned an error")
	}

	result, ok := raw["result"]
	if !ok {
		return false, "", nil
	}
	found, name := findMitmproxyProfileInValue(result)
	return found, name, nil
}

func findMitmproxyProfileInValue(v any) (bool, string) {
	switch node := v.(type) {
	case []any:
		for _, item := range node {
			if ok, name := findMitmproxyProfileInValue(item); ok {
				return true, name
			}
		}
	case map[string]any:
		// If payloadType is present and clearly non-certificate (e.g. Wi-Fi/VPN/MDM),
		// do not falsely treat it as a CA certificate profile.
		if pt := strings.ToLower(jsonString(node, "payloadType")); pt != "" {
			if !strings.Contains(pt, "security") && !strings.Contains(pt, "cert") && pt != "configuration" {
				return false, ""
			}
		}
		for _, key := range []string{"displayName", "name", "payloadDisplayName", "identifier", "payloadIdentifier"} {
			if val, ok := node[key].(string); ok {
				if strings.Contains(strings.ToLower(val), "mitmproxy") {
					return true, strings.TrimSpace(val)
				}
			}
		}
		for _, child := range node {
			if ok, name := findMitmproxyProfileInValue(child); ok {
				return true, name
			}
		}
	}
	return false, ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstMap(root map[string]any, dottedPaths ...string) map[string]any {
	for _, p := range dottedPaths {
		cur := root
		parts := strings.Split(p, ".")
		ok := true
		for _, part := range parts {
			next, exists := cur[part]
			if !exists {
				ok = false
				break
			}
			m, isMap := next.(map[string]any)
			if !isMap {
				ok = false
				break
			}
			cur = m
		}
		if ok && cur != nil {
			return cur
		}
	}
	return nil
}

func jsonString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}
