package main

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/getlantern/systray"
)

type physicalActionOutcome struct {
	Kind      string
	Serial    string
	Message   string
	Err       error
	Component string
}

var (
	physicalResultC      = make(chan physicalActionOutcome, 16)
	pendingPhoneLaunches = map[string]bool{}
	mIOSEmptyNotice      *systray.MenuItem
	mIOSOpenSetupQuick   *systray.MenuItem
	mAndroidEmptyNotice  *systray.MenuItem
	mAndroidSetupQuick   *systray.MenuItem
)

func initPhysicalDevicesSubmenu() {
	if mPhysical == nil {
		return
	}

	defaultSetupPlatform := "ios"
	if runtime.GOOS == "windows" {
		defaultSetupPlatform = "android"
	}
	mOpenMobileSetup = mPhysical.AddSubMenuItem(
		"Open Phone Setup Guide (QR & Verify)...",
		"Open the local iPhone & Android setup guide with pre-flight Wi-Fi check, QR code, raw CA cert download, SHA-256 fingerprint, and live HTTPS verification",
	)
	wirePhysicalAction(physicalAction{Kind: "open_setup", Platform: defaultSetupPlatform}, mOpenMobileSetup)

	lanAddr := formatLANProxyAddress(detectPrimaryLANIP())
	mAllowLAN = mPhysical.AddSubMenuItemCheckbox(
		fmt.Sprintf("Allow LAN Devices (%s)", lanAddr),
		"Bind proxy listener to 0.0.0.0:8899 so phones on your Wi-Fi can connect (Web UI stays 127.0.0.1 only; host loopback blocked for LAN clients; disable on untrusted/public Wi-Fi)",
		isAllowLANEnabled(),
	)
	wirePhysicalAction(physicalAction{Kind: "toggle_lan"}, mAllowLAN)

	mCopyLANAddr = mPhysical.AddSubMenuItem(
		fmt.Sprintf("Copy Proxy Address (%s)", lanAddr),
		"Copy LAN proxy Server:Port to clipboard",
	)
	wirePhysicalAction(physicalAction{Kind: "copy_lan"}, mCopyLANAddr)

	mActiveClientsHeader = mPhysical.AddSubMenuItem("Registered & Active Devices", "Live mobile devices registered via QR setup or observed in mitmweb /flows & /events")
	mActiveClientsHeader.Disable()
	mActiveClientsHeader.Hide()

	for i := 0; i < maxActiveLANClientSlots; i++ {
		slot := mPhysical.AddSubMenuItem("", "Registered or active mobile device status")
		slot.Disable()
		slot.Hide()
		activeClientSlots[i] = slot
	}

	// Dedicated container submenus keep iPhone and Android devices strictly separated
	// and always discoverable regardless of plug-in order.
	mIOSDevicesHeader = mPhysical.AddSubMenuItem("iPhones (0)", "Physical iOS/iPadOS devices (USB via macOS devicectl + Wi-Fi QR setup)")
	mIOSEmptyNotice = mIOSDevicesHeader.AddSubMenuItem("No USB iPhones detected — scan QR over Wi-Fi", "Connect an iPhone via USB on macOS or scan the iPhone QR code over Wi-Fi")
	mIOSEmptyNotice.Disable()
	mIOSOpenSetupQuick = mIOSDevicesHeader.AddSubMenuItem("Open iPhone Setup & Verify (QR)...", "Open QR onboarding and live HTTPS verification guide for iPhone")
	wirePhysicalAction(physicalAction{Kind: "open_setup", Platform: "ios"}, mIOSOpenSetupQuick)

	mAndroidPhysHeader = mPhysical.AddSubMenuItem("Android Devices (0)", "Physical Android devices (USB via adb + Wi-Fi QR setup)")
	mAndroidEmptyNotice = mAndroidPhysHeader.AddSubMenuItem("No USB Android connected — use USB debugging or QR", "Connect a physical Android device via USB (adb) or scan the Android QR code over Wi-Fi")
	mAndroidEmptyNotice.Disable()
	mAndroidSetupQuick = mAndroidPhysHeader.AddSubMenuItem("Open Android Setup & Verify (QR)...", "Open QR onboarding and live HTTPS verification guide for Android")
	wirePhysicalAction(physicalAction{Kind: "open_setup", Platform: "android"}, mAndroidSetupQuick)
}

func wirePhysicalAction(act physicalAction, item *systray.MenuItem) {
	go func() {
		for range item.ClickedCh {
			select {
			case physicalActionC <- act:
			default:
			}
		}
	}()
}

func syncPhysicalDevicesSubmenu() {
	if mPhysical == nil {
		return
	}
	mPhysical.Enable()

	now := time.Now()
	lanIP := detectPrimaryLANIP()
	lanAddr := formatLANProxyAddress(lanIP)
	lanEnabled := isAllowLANEnabled()
	lanListening := isMitmListeningOnLAN()
	mitmRunning := isMitmproxyRunning()
	certAvailable := mitmproxyCertExists()
	activeProf, _ := getSelectedProfile()
	pinnedByProfile := profilePinsListenHost(activeProf)

	regSnap := appDeviceRegistry.Snapshot(now)
	activeClients := regSnap.ActiveClients
	iosDevices := regSnap.IOSDevices
	androidDevices := regSnap.AndroidDevices

	// Build unified registered/active device entries from DeviceRegistry so QR-registered
	// phones appear immediately in the tray even before proxy traffic begins.
	var activeSummaries []trayDeviceSummary
	seenUSBReverse := false
	for _, dev := range regSnap.Devices {
		if dev.Traffic == nil && !dev.Verification.LANOK && dev.SessionSID == "" {
			continue
		}
		if dev.Traffic != nil && dev.Traffic.USBReverse {
			seenUSBReverse = true
		}
		activeSummaries = append(activeSummaries, formatManagedDeviceTraySummary(dev, now))
	}
	for _, cl := range activeClients {
		if cl.USBReverse && !seenUSBReverse {
			activeSummaries = append(activeSummaries, trayDeviceSummary{
				title:   "● " + cl.DisplayLabel(now),
				tooltip: fmt.Sprintf("Shared Android USB reverse traffic (%d flows, %d HTTPS)", cl.FlowCount, cl.HTTPSFlowCount),
				tlsWarn: cl.State == "https_untrusted",
			})
		}
	}

	hasTLSWarning := false
	for _, s := range activeSummaries {
		if s.tlsWarn {
			hasTLSWarning = true
			break
		}
	}

	// 1. Top-level Physical Devices menu title
	connectedCount := len(iosDevices) + len(androidDevices)
	lanWord := "Off"
	if lanListening {
		lanWord = "On"
	} else if lanEnabled {
		lanWord = "Pending"
	}
	hasActiveAndroidUSB := false
	hasStaleAndroidUSB := false
	for _, d := range androidDevices {
		if d.IsUSBProxyConfigured() {
			hasActiveAndroidUSB = true
		} else if d.IsStaleUSBProxy() {
			hasStaleAndroidUSB = true
		}
	}

	switch {
	case hasStaleAndroidUSB:
		mPhysical.SetTitle("Physical Devices (⚠ Stale Android USB Proxy)")
	case hasActiveAndroidUSB:
		mPhysical.SetTitle("Physical Devices (⚡ Android USB Proxy On)")
	case len(activeSummaries) > 0 && hasTLSWarning:
		mPhysical.SetTitle(fmt.Sprintf("Physical Devices (%d active · ⚠)", len(activeSummaries)))
	case len(activeSummaries) > 0:
		mPhysical.SetTitle(fmt.Sprintf("Physical Devices (%d active)", len(activeSummaries)))
	case connectedCount > 0:
		mPhysical.SetTitle(fmt.Sprintf("Physical Devices (%d connected · LAN: %s)", connectedCount, lanWord))
	default:
		mPhysical.SetTitle(fmt.Sprintf("Physical Devices (LAN: %s)", lanWord))
	}

	// 2. Shared controls
	if mAllowLAN != nil {
		if pinnedByProfile {
			mAllowLAN.SetTitle(fmt.Sprintf("Allow LAN Devices — Pinned by profile %q", activeProf.Name))
			mAllowLAN.SetTooltip("Active profile overrides listen_host/mode; edit the profile to change LAN binding.")
			if lanListening {
				mAllowLAN.Check()
			} else {
				mAllowLAN.Uncheck()
			}
			mAllowLAN.Disable()
		} else {
			mAllowLAN.SetTitle(fmt.Sprintf("Allow LAN Devices (%s)", lanAddr))
			mAllowLAN.SetTooltip("Bind proxy listener to 0.0.0.0:8899 so phones on your Wi-Fi can connect (Web UI stays 127.0.0.1 only; host loopback blocked for LAN clients; disable on untrusted/public Wi-Fi)")
			if lanEnabled {
				mAllowLAN.Check()
			} else {
				mAllowLAN.Uncheck()
			}
			mAllowLAN.Enable()
		}
	}

	if mCopyLANAddr != nil {
		if lanIP == "" {
			mCopyLANAddr.SetTitle("Copy Proxy Address — No LAN IP detected")
			mCopyLANAddr.Disable()
		} else {
			mCopyLANAddr.SetTitle(fmt.Sprintf("Copy Proxy Address (%s)", lanAddr))
			mCopyLANAddr.Enable()
		}
	}

	if mOpenMobileSetup != nil {
		mOpenMobileSetup.Enable()
	}

	// 3. Registered & active mobile devices from DeviceRegistry
	if len(activeSummaries) > 0 {
		mActiveClientsHeader.SetTitle(fmt.Sprintf("Registered & Active Devices (%d)", len(activeSummaries)))
		mActiveClientsHeader.Show()
		mActiveClientsHeader.Disable()
	} else {
		mActiveClientsHeader.Hide()
	}

	for i := 0; i < maxActiveLANClientSlots; i++ {
		slot := activeClientSlots[i]
		if slot == nil {
			continue
		}
		if i >= len(activeSummaries) {
			slot.Hide()
			continue
		}
		s := activeSummaries[i]
		slot.SetTitle(s.title)
		slot.SetTooltip(s.tooltip)
		slot.Show()
		slot.Disable()
	}

	// 4. Separate iPhones container submenu (always visible for clear platform separation)
	iosRegisteredCount := 0
	for _, dev := range regSnap.Devices {
		if dev.Platform == "ios" {
			iosRegisteredCount++
		}
	}
	mIOSDevicesHeader.SetTitle(fmt.Sprintf("iPhones (%d)", iosRegisteredCount))
	mIOSDevicesHeader.Show()
	mIOSDevicesHeader.Enable()
	if len(iosDevices) == 0 {
		if runtime.GOOS == "darwin" {
			mIOSEmptyNotice.SetTitle("No USB iPhones detected — scan QR over Wi-Fi")
		} else {
			mIOSEmptyNotice.SetTitle("Connect iPhone over Wi-Fi via QR Setup Guide")
		}
		mIOSEmptyNotice.Show()
	} else {
		mIOSEmptyNotice.Hide()
	}
	mIOSOpenSetupQuick.Enable()

	visibleIOS := make(map[string]bool, len(iosDevices))
	for _, dev := range iosDevices {
		d := dev
		visibleIOS[d.Identifier] = true
		menu, ok := iosDeviceItems[d.Identifier]
		if !ok {
			menu = &iosDeviceMenu{
				root: mIOSDevicesHeader.AddSubMenuItem(d.DisplayName(), fmt.Sprintf("Connected physical iOS device (%s)", d.Identifier)),
			}
			menu.hostStatus = menu.root.AddSubMenuItem("", "Host LAN proxy status")
			menu.hostStatus.Disable()
			menu.caStatus = menu.root.AddSubMenuItem("", "Installed mitmproxy CA configuration profile & trust status")
			menu.caStatus.Disable()
			menu.trafficStatus = menu.root.AddSubMenuItem("", "Live registration, proxy & HTTPS trust status from DeviceRegistry")
			menu.trafficStatus.Disable()
			if runtime.GOOS == "darwin" {
				menu.openOnPhone = menu.root.AddSubMenuItem("Open Setup on iPhone (Safari)", "Launch the local setup page directly in Safari on this iPhone via USB (iPhone still needs Wi-Fi on the same network)")
				wirePhysicalAction(physicalAction{Kind: "ios_open_on_phone", Platform: "ios", Serial: d.Identifier}, menu.openOnPhone)
			}
			menu.openSetup = menu.root.AddSubMenuItem("Open iPhone Setup & Verify (QR)...", "Open QR onboarding and live HTTPS verification guide for this iPhone")
			iosDeviceItems[d.Identifier] = menu
			wirePhysicalAction(physicalAction{Kind: "open_setup", Platform: "ios", Serial: d.Identifier}, menu.openSetup)
		} else {
			menu.root.Show()
		}

		menu.root.SetTitle(d.DisplayName())
		menu.root.Enable()

		switch {
		case !mitmRunning:
			menu.hostStatus.SetTitle("Host Proxy: ✗ mitmproxy stopped")
		case lanListening:
			menu.hostStatus.SetTitle(fmt.Sprintf("Host Proxy: ✓ Listening (%s)", lanAddr))
		default:
			menu.hostStatus.SetTitle("Host Proxy: ✗ LAN Mode Off (enable above)")
		}
		menu.hostStatus.Disable()

		// Read reconciled traffic & verification state directly from the unified DeviceRegistry.
		managedIOS := regSnap.FindDeviceByIOSID(d.Identifier)
		var matchedIOS *LANClientStatus
		var iosVer DeviceVerification
		if managedIOS != nil {
			matchedIOS = managedIOS.Traffic
			iosVer = managedIOS.Verification
		}

		if iosVer.CATrusted {
			if d.CAProfileChecked && d.CAProfileInstalled {
				menu.caStatus.SetTitle("CA: ✓ Profile Installed · Full Trust Verified")
			} else {
				menu.caStatus.SetTitle("CA: ✓ Full Trust Verified Live")
			}
		} else {
			menu.caStatus.SetTitle(d.CAStatusSummary())
		}
		menu.caStatus.SetTooltip("Checked via xcrun devicectl (profile install) and live HTTPS probe / decrypted flows (Full Trust).")
		menu.caStatus.Disable()

		switch {
		case len(iosDevices) > 1 && matchedIOS == nil && hasPlatformClient(activeClients, "ios"):
			menu.trafficStatus.SetTitle("Traffic: See Registered & Active Devices above")
			menu.trafficStatus.SetTooltip("Multiple iPhones connected; iOS does not expose per-device Wi-Fi IPs over USB, so active clients are listed by IP above.")
		case matchedIOS != nil && matchedIOS.State == "https_ok":
			menu.trafficStatus.SetTitle(fmt.Sprintf("Traffic: ✓ Proxying HTTPS (%s · %s)", matchedIOS.IP, formatRelativeAge(matchedIOS.LastSeen, now)))
			menu.trafficStatus.SetTooltip("Decrypted HTTPS flows observed from this iOS client in mitmweb.")
		case matchedIOS != nil && matchedIOS.State == "https_untrusted":
			menu.trafficStatus.SetTitle("Traffic: ⚠ Proxy Active — HTTPS Untrusted")
			menu.trafficStatus.SetTooltip("TLS handshakes are failing from " + matchedIOS.IP + ". Enable Full Trust in iPhone Settings → General → About → Certificate Trust Settings.")
		case matchedIOS != nil:
			menu.trafficStatus.SetTitle(fmt.Sprintf("Traffic: HTTP only (%s · %s)", matchedIOS.IP, formatRelativeAge(matchedIOS.LastSeen, now)))
			menu.trafficStatus.SetTooltip("HTTP requests seen from " + matchedIOS.IP + "; open an HTTPS page or run Setup Verify to confirm CA trust.")
		case iosVer.SetupPageReached && iosVer.ClientIP != "":
			menu.trafficStatus.SetTitle(fmt.Sprintf("Setup: ✓ Setup page reached (%s)", iosVer.ClientIP))
			menu.trafficStatus.SetTooltip("Phone reached Setup Guide from " + iosVer.ClientIP + ". Enable Wi-Fi proxy to route traffic.")
		case !lanListening:
			menu.trafficStatus.SetTitle("Network: ○ Waiting for setup · Wi-Fi proxy off")
			menu.trafficStatus.SetTooltip("Open Phone Setup Guide on Wi-Fi, then enable Allow LAN Devices so your iPhone can proxy traffic.")
		default:
			if d.Transport == "localNetwork" {
				menu.trafficStatus.SetTitle("Network: 📶 Detected on local network · Waiting for setup")
			} else {
				menu.trafficStatus.SetTitle("Network: 🔌 USB connected · Wi-Fi unknown")
			}
			menu.trafficStatus.SetTooltip("iOS does not expose Wi-Fi status or manual proxy settings over USB. Connect iPhone to the same Wi-Fi and open Setup Guide.")
		}
		menu.trafficStatus.Disable()
		if menu.openOnPhone != nil {
			if lanIP != "" && !pendingPhoneLaunches["ios:"+d.Identifier] {
				menu.openOnPhone.Enable()
			} else {
				menu.openOnPhone.Disable()
			}
		}
		menu.openSetup.Enable()
	}

	for id, menu := range iosDeviceItems {
		if !visibleIOS[id] {
			menu.root.Hide()
		}
	}

	// 5. Separate Android Devices container submenu (always visible for clear platform separation)
	androidRegisteredCount := 0
	for _, dev := range regSnap.Devices {
		if dev.Platform == "android" {
			androidRegisteredCount++
		}
	}
	mAndroidPhysHeader.SetTitle(fmt.Sprintf("Android Devices (%d)", androidRegisteredCount))
	mAndroidPhysHeader.Show()
	mAndroidPhysHeader.Enable()
	if len(androidDevices) == 0 {
		mAndroidEmptyNotice.Show()
	} else {
		mAndroidEmptyNotice.Hide()
	}
	mAndroidSetupQuick.Enable()

	usbProxyCount := regSnap.USBProxyCount

	visibleAndroid := make(map[string]bool, len(androidDevices))
	for _, dev := range androidDevices {
		d := dev
		visibleAndroid[d.Serial] = true
		menu, ok := androidPhysItems[d.Serial]
		if !ok {
			menu = &androidPhysicalMenu{
				root: mAndroidPhysHeader.AddSubMenuItem(d.DisplayName(), d.CapabilitiesTooltip()),
			}
			menu.proxyStatus = menu.root.AddSubMenuItem("", "Live global http_proxy & adb reverse state")
			menu.proxyStatus.Disable()
			menu.caStatus = menu.root.AddSubMenuItem("", "User CA certificate trust status")
			menu.caStatus.Disable()
			menu.lastError = menu.root.AddSubMenuItem("", "Last Android physical device action error")
			menu.lastError.Disable()
			menu.lastError.Hide()
			menu.enableUSBProxy = menu.root.AddSubMenuItem(
				fmt.Sprintf("Enable USB Proxy (adb reverse %s:%s)", proxyHost, proxyPort),
				"Set up adb reverse tcp:8899 and global http_proxy without root or Wi-Fi IP setup (note: USB-reversed apps arrive as host loopback; disable before unplugging or rebooting)",
			)
			menu.disableProxy = menu.root.AddSubMenuItem("Disable Device Proxy", "Clear global http_proxy (:0) and remove adb reverse tunnel")
			menu.pushCert = menu.root.AddSubMenuItem("Push CA Cert to Downloads & Open Settings", "Push mitmproxy-ca-cert.crt to /sdcard/Download and open Android Security settings")
			menu.openOnPhone = menu.root.AddSubMenuItem("Open Setup on Phone (Browser)", "Open the local setup page directly in this Android phone's browser via USB (phone needs Wi-Fi on the same network)")
			menu.openSetup = menu.root.AddSubMenuItem("Open Android Setup & Verify (QR)...", "Open QR onboarding and live HTTPS verification guide for Android")
			androidPhysItems[d.Serial] = menu
			wirePhysicalAction(physicalAction{Kind: "android_usb_proxy", Serial: d.Serial, Platform: "android"}, menu.enableUSBProxy)
			wirePhysicalAction(physicalAction{Kind: "android_disable_proxy", Serial: d.Serial, Platform: "android"}, menu.disableProxy)
			wirePhysicalAction(physicalAction{Kind: "android_push_cert", Serial: d.Serial, Platform: "android"}, menu.pushCert)
			wirePhysicalAction(physicalAction{Kind: "android_open_on_phone", Serial: d.Serial, Platform: "android"}, menu.openOnPhone)
			wirePhysicalAction(physicalAction{Kind: "open_setup", Serial: d.Serial, Platform: "android"}, menu.openSetup)
		} else {
			menu.root.Show()
		}

		menu.root.SetTitle(d.DisplayName())
		menu.root.SetTooltip(d.CapabilitiesTooltip())
		menu.root.Enable()

		menu.proxyStatus.SetTitle(d.ProxySummary(lanIP))
		menu.proxyStatus.SetTooltip(d.CapabilitiesTooltip())
		menu.proxyStatus.Disable()

		// Read reconciled traffic & CA-trust verification directly from the unified DeviceRegistry.
		managedAndroid := regSnap.FindDeviceByAndroidSerial(d.Serial)
		var matchedAndroid *LANClientStatus
		var androidVer DeviceVerification
		if managedAndroid != nil {
			matchedAndroid = managedAndroid.Traffic
			androidVer = managedAndroid.Verification
		}
		switch {
		case matchedAndroid != nil && matchedAndroid.State == "https_ok":
			menu.caStatus.SetTitle(fmt.Sprintf("CA Trust: ✓ Verified Live (%s)", formatRelativeAge(matchedAndroid.LastSeen, now)))
			menu.caStatus.SetTooltip("Decrypted HTTPS flows observed from this Android device (User CA trusted in browser / debug app).")
		case matchedAndroid != nil && matchedAndroid.State == "https_untrusted":
			menu.caStatus.SetTitle("CA Trust: ⚠ HTTPS Untrusted — Install User CA")
			menu.caStatus.SetTooltip("TLS handshakes are failing. Push or download mitmproxy-ca-cert.crt and install via Settings → Security → Install a certificate → CA certificate.")
		case androidVer.CATrusted:
			menu.caStatus.SetTitle("CA Trust: ✓ Verified via Setup Probe")
			menu.caStatus.SetTooltip("HTTPS probe succeeded from " + androidVer.ClientIP)
		case d.IsUSBProxyConfigured() && usbProxyCount > 1:
			menu.caStatus.SetTitle("CA Trust: See Active Mobile Clients (shared USB)")
			menu.caStatus.SetTooltip("Multiple Android devices share USB reverse 127.0.0.1; see Active Mobile Clients above or verify via QR setup.")
		default:
			menu.caStatus.SetTitle("CA Trust: Verify via Setup (User CA · unrooted)")
			menu.caStatus.SetTooltip("Unrooted Android blocks reading /data/misc/user/0/cacerts-added via adb. Use Open Android Setup & Verify to confirm HTTPS trust.")
		}
		menu.caStatus.Disable()

		if errMsg := androidPhysLastError[d.Serial]; errMsg != "" {
			menu.lastError.SetTitle("⚠ " + truncateMenuText(errMsg, 72))
			menu.lastError.SetTooltip(errMsg)
			menu.lastError.Disable()
			menu.lastError.Show()
		} else {
			menu.lastError.Hide()
		}

		if !d.Online() {
			menu.enableUSBProxy.Disable()
			menu.disableProxy.Disable()
			menu.pushCert.Disable()
			if menu.openOnPhone != nil {
				menu.openOnPhone.Disable()
			}
		} else {
			if menu.openOnPhone != nil {
				if lanIP != "" && !pendingPhoneLaunches["android:"+d.Serial] {
					menu.openOnPhone.Enable()
				} else {
					menu.openOnPhone.Disable()
				}
			}
			if d.IsUSBProxyConfigured() {
				menu.enableUSBProxy.SetTitle(fmt.Sprintf("USB Proxy ✓ Active (%s:%s)", proxyHost, proxyPort))
				menu.enableUSBProxy.Disable()
				menu.disableProxy.Enable()
			} else if d.IsStaleUSBProxy() {
				menu.enableUSBProxy.SetTitle(fmt.Sprintf("Re-enable USB Proxy (restore tunnel %s:%s)", proxyHost, proxyPort))
				menu.enableUSBProxy.Enable()
				menu.disableProxy.Enable()
			} else {
				menu.enableUSBProxy.SetTitle(fmt.Sprintf("Enable USB Proxy (adb reverse %s:%s)", proxyHost, proxyPort))
				menu.enableUSBProxy.Enable()
				if d.ProxyEnabled || d.USBReverseActive {
					menu.disableProxy.Enable()
				} else {
					menu.disableProxy.Disable()
				}
			}

			if !certAvailable {
				menu.pushCert.SetTitle("Push CA Cert — Start mitmproxy first")
				menu.pushCert.Disable()
			} else {
				menu.pushCert.SetTitle("Push CA Cert to Downloads & Open Settings")
				menu.pushCert.Enable()
			}
		}
		menu.openSetup.Enable()
	}

	for serial, menu := range androidPhysItems {
		if !visibleAndroid[serial] {
			menu.root.Hide()
			delete(androidPhysLastError, serial)
		}
	}
}

type trayDeviceSummary struct {
	title   string
	tooltip string
	tlsWarn bool
}

func formatManagedDeviceTraySummary(dev ManagedDevice, now time.Time) trayDeviceSummary {
	label := dev.Name
	if label == "" {
		label = dev.IP
	}
	if label == "" {
		label = dev.ID
	}
	if dev.IP != "" && !strings.Contains(label, dev.IP) {
		label = fmt.Sprintf("%s (%s)", label, dev.IP)
	}
	if dev.Traffic != nil {
		cl := dev.Traffic
		age := formatRelativeAge(cl.LastSeen, now)
		switch cl.State {
		case "https_ok":
			return trayDeviceSummary{
				title:   fmt.Sprintf("● %s · HTTPS ✓ (%s)", label, age),
				tooltip: fmt.Sprintf("Live %s device in mitmweb (%d flows, %d HTTPS)", dev.Platform, cl.FlowCount, cl.HTTPSFlowCount),
			}
		case "https_untrusted":
			return trayDeviceSummary{
				title:   fmt.Sprintf("● %s · ⚠ HTTPS Untrusted", label),
				tooltip: "Proxy is routing traffic, but TLS handshakes failed (" + truncateMenuText(cl.LastTLSErrorMsg, 120) + ").",
				tlsWarn: true,
			}
		default:
			return trayDeviceSummary{
				title:   fmt.Sprintf("● %s · HTTP only (%s)", label, age),
				tooltip: fmt.Sprintf("HTTP flows observed from %s (%d flows)", label, cl.FlowCount),
			}
		}
	}
	if dev.Verification.CATrusted {
		return trayDeviceSummary{
			title:   fmt.Sprintf("● %s · CA ✓ · Proxy ○", label),
			tooltip: "Device passed cryptographic HTTPS CA probe; awaiting proxied traffic.",
		}
	}
	if dev.Verification.SetupPageReached {
		return trayDeviceSummary{
			title:   fmt.Sprintf("● %s · Setup page reached ✓", label),
			tooltip: "Device opened Setup Guide over Wi-Fi; awaiting CA trust & proxy setup.",
		}
	}
	if dev.Android != nil && dev.Android.IsUSBProxyConfigured() {
		return trayDeviceSummary{
			title:   fmt.Sprintf("● %s · USB proxy configured ✓", label),
			tooltip: "Android USB reverse proxy is active; awaiting proxied traffic.",
		}
	}
	return trayDeviceSummary{
		title:   fmt.Sprintf("● %s · Connected", label),
		tooltip: "Device detected; open Setup Guide to verify CA trust and proxy routing.",
	}
}

func hasPlatformClient(clients []LANClientStatus, platform string) bool {
	for i := range clients {
		if clients[i].PlatformHint == platform {
			return true
		}
	}
	return false
}

func handlePhysicalDeviceAction(act physicalAction) {
	switch act.Kind {
	case "toggle_lan":
		disableAllActions()
		next := !isAllowLANEnabled()
		setTransientStatus("Updating LAN mode…")
		go func() {
			msg, err := toggleLANMode(next)
			physicalResultC <- physicalActionOutcome{Kind: act.Kind, Message: msg, Err: err, Component: "mobile"}
		}()

	case "copy_lan":
		lanIP := detectPrimaryLANIP()
		if lanIP == "" {
			setTransientStatus("No active LAN IPv4 address detected")
			return
		}
		addr := formatLANProxyAddress(lanIP)
		if err := copyToClipboard(addr); err != nil {
			logDiagError("mobile", "copy LAN address %q failed: %v", addr, err)
			setTransientStatus("Failed to copy address: " + err.Error())
			return
		}
		logDiagInfo("mobile", "copied LAN proxy address %s to clipboard", addr)
		setTransientStatus("Copied proxy address: " + addr)

	case "open_setup":
		if err := appMobileSetupServer.EnsureStarted(); err != nil {
			logDiagError("mobile", "failed to start mobile setup server: %v", err)
			setTransientStatus("Failed to start setup guide: " + err.Error())
			return
		}
		triggerIOSDeviceRefresh()
		triggerAndroidPhysicalRefresh()
		devID := ""
		if act.Serial != "" && (act.Platform == "ios" || act.Platform == "android") {
			devID = act.Platform + ":" + act.Serial
		}
		url := appMobileSetupServer.DesktopURL(act.Platform, devID)
		if err := openURL(url); err != nil {
			logDiagError("mobile", "failed to open setup guide browser (platform=%s, device=%s): %v", act.Platform, devID, err)
			setTransientStatus("Failed to open browser: " + err.Error())
			return
		}
		logDiagInfo("mobile", "opened phone setup guide (platform=%s, device=%s)", act.Platform, devID)
		setTransientStatus("Opened Phone Setup Guide in browser")

	case "ios_open_on_phone":
		launchKey := "ios:" + act.Serial
		if pendingPhoneLaunches[launchKey] {
			return
		}
		if err := appMobileSetupServer.EnsureStarted(); err != nil {
			logDiagError("ios", "failed to start mobile setup server for iPhone launch: %v", err)
			setTransientStatus("Failed to start setup server: " + err.Error())
			return
		}
		lanIP := detectPrimaryLANIP()
		setupURL := appMobileSetupServer.MobileURL(lanIP, "ios")
		if setupURL == "" {
			setTransientStatus("No active LAN IP detected — connect to Wi-Fi/Ethernet first")
			return
		}
		pendingPhoneLaunches[launchKey] = true
		if menu, ok := iosDeviceItems[act.Serial]; ok && menu.openOnPhone != nil {
			menu.openOnPhone.Disable()
		}
		setTransientStatus("Opening setup page in Safari on iPhone…")
		go func(id, targetURL string) {
			msg, err := openSetupURLOnIOSDevice(id, targetURL)
			physicalResultC <- physicalActionOutcome{Kind: act.Kind, Serial: id, Message: msg, Err: err, Component: "ios"}
		}(act.Serial, setupURL)

	case "android_open_on_phone":
		launchKey := "android:" + act.Serial
		if pendingPhoneLaunches[launchKey] {
			return
		}
		if err := appMobileSetupServer.EnsureStarted(); err != nil {
			logDiagError("android-physical", "failed to start mobile setup server for Android launch: %v", err)
			setTransientStatus("Failed to start setup server: " + err.Error())
			return
		}
		lanIP := detectPrimaryLANIP()
		setupURL := appMobileSetupServer.MobileURL(lanIP, "android")
		if setupURL == "" {
			setTransientStatus("No active LAN IP detected — connect to Wi-Fi/Ethernet first")
			return
		}
		pendingPhoneLaunches[launchKey] = true
		if menu, ok := androidPhysItems[act.Serial]; ok && menu.openOnPhone != nil {
			menu.openOnPhone.Disable()
		}
		setTransientStatus("Opening setup page in browser on Android…")
		go func(serial, targetURL string) {
			msg, err := openSetupURLOnAndroidDevice(serial, targetURL)
			physicalResultC <- physicalActionOutcome{Kind: act.Kind, Serial: serial, Message: msg, Err: err, Component: "android-physical"}
		}(act.Serial, setupURL)

	case "android_usb_proxy":
		disableAllActions()
		setTransientStatus("Enabling Android USB proxy…")
		go func(serial string) {
			msg, err := enablePhysicalAndroidUSBProxy(serial)
			physicalResultC <- physicalActionOutcome{Kind: act.Kind, Serial: serial, Message: msg, Err: err, Component: "android-physical"}
		}(act.Serial)

	case "android_disable_proxy":
		disableAllActions()
		setTransientStatus("Disabling Android proxy…")
		go func(serial string) {
			msg, err := disablePhysicalAndroidProxy(serial)
			physicalResultC <- physicalActionOutcome{Kind: act.Kind, Serial: serial, Message: msg, Err: err, Component: "android-physical"}
		}(act.Serial)

	case "android_push_cert":
		disableAllActions()
		setTransientStatus("Pushing CA cert to Android…")
		go func(serial string) {
			msg, err := pushCACertToPhysicalAndroid(serial)
			physicalResultC <- physicalActionOutcome{Kind: act.Kind, Serial: serial, Message: msg, Err: err, Component: "android-physical"}
		}(act.Serial)
	}
}

func applyPhysicalActionOutcome(out physicalActionOutcome) {
	if out.Kind == "ios_open_on_phone" && out.Serial != "" {
		delete(pendingPhoneLaunches, "ios:"+out.Serial)
	} else if out.Kind == "android_open_on_phone" && out.Serial != "" {
		delete(pendingPhoneLaunches, "android:"+out.Serial)
	}
	if out.Err != nil {
		errMsg := out.Err.Error()
		if out.Serial != "" && out.Component == "android-physical" {
			androidPhysLastError[out.Serial] = errMsg
		}
		logDiagError(out.Component, "action=%s serial=%s failed: %s", out.Kind, out.Serial, errMsg)
		setTransientStatus("Error: " + errMsg)
		return
	}
	if out.Serial != "" && out.Component == "android-physical" {
		delete(androidPhysLastError, out.Serial)
	}
	logDiagInfo(out.Component, "action=%s serial=%s: %s", out.Kind, out.Serial, out.Message)
	setTransientStatus(out.Message)
}
