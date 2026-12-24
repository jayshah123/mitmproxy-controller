package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/getlantern/systray"
)

// Menu items (global for access in updateStatus)
var (
	mStatus       *systray.MenuItem
	mStartMitm    *systray.MenuItem
	mStopMitm     *systray.MenuItem
	mEnableProxy  *systray.MenuItem
	mDisableProxy *systray.MenuItem
	mProfiles     *systray.MenuItem
	mEditProfile  *systray.MenuItem
	mOpenScripts  *systray.MenuItem
	mViewFlows     *systray.MenuItem
	mClearFlows    *systray.MenuItem
	mExportHar     *systray.MenuItem
	mPastCaptures  *systray.MenuItem
	mRevealLogs    *systray.MenuItem
	mOpenDiagLog   *systray.MenuItem
	mRevealDiagLog *systray.MenuItem
	mOpenMitmHome  *systray.MenuItem
	mEditConfig   *systray.MenuItem
	mInstallCert  *systray.MenuItem
	mRemoveCert   *systray.MenuItem
	mSimulators   *systray.MenuItem
	mEmulators    *systray.MenuItem
	mPhysical     *systray.MenuItem
)

var (
	profileItems      = map[string]*systray.MenuItem{}
	profileSelectionC = make(chan string, 32)
)

var (
	simulatorItems      = map[string]*systray.MenuItem{}
	simulatorSelectionC = make(chan string, 32)
	mNoSimulators       *systray.MenuItem
)

type emulatorMenu struct {
	root         *systray.MenuItem
	info         *systray.MenuItem
	lastError    *systray.MenuItem
	installCert  *systray.MenuItem
	enableProxy  *systray.MenuItem
	disableProxy *systray.MenuItem
	reboot       *systray.MenuItem
}

type emulatorAction struct {
	Serial string
	Kind   string // "install_cert", "enable_proxy", "disable_proxy", "reboot"
}

var (
	emulatorItems     = map[string]*emulatorMenu{}
	emulatorLastError = map[string]string{}
	emulatorActionC   = make(chan emulatorAction, 32)
	mNoEmulators      *systray.MenuItem
	mOfflineEmulators *systray.MenuItem
	mPhysicalDevices  *systray.MenuItem
)

const maxActiveLANClientSlots = 5

type iosDeviceMenu struct {
	root          *systray.MenuItem
	hostStatus    *systray.MenuItem
	caStatus      *systray.MenuItem
	trafficStatus *systray.MenuItem
	openOnPhone   *systray.MenuItem
	openSetup     *systray.MenuItem
}

type androidPhysicalMenu struct {
	root           *systray.MenuItem
	proxyStatus    *systray.MenuItem
	caStatus       *systray.MenuItem
	lastError      *systray.MenuItem
	enableUSBProxy *systray.MenuItem
	disableProxy   *systray.MenuItem
	pushCert       *systray.MenuItem
	openOnPhone    *systray.MenuItem
	openSetup      *systray.MenuItem
}

type physicalAction struct {
	Kind     string // "toggle_lan", "copy_lan", "open_setup", "ios_open_on_phone", "android_open_on_phone", "android_usb_proxy", "android_disable_proxy", "android_push_cert"
	Serial   string
	Platform string // "ios" or "android"
}

var (
	mAllowLAN            *systray.MenuItem
	mCopyLANAddr         *systray.MenuItem
	mOpenMobileSetup     *systray.MenuItem
	mActiveClientsHeader *systray.MenuItem
	activeClientSlots    [maxActiveLANClientSlots]*systray.MenuItem
	mIOSDevicesHeader    *systray.MenuItem
	iosDeviceItems       = map[string]*iosDeviceMenu{}
	mAndroidPhysHeader   *systray.MenuItem
	androidPhysItems     = map[string]*androidPhysicalMenu{}
	androidPhysLastError = map[string]string{}
	physicalActionC      = make(chan physicalAction, 32)
	hostRefreshC         = make(chan struct{}, 4)
)

var (
	transientStatus      string
	transientStatusUntil time.Time
)

type harExportOutcome struct {
	res      harExportResult
	err      error
	fromLive bool
}

var (
	pastCaptureSlots [maxLogFiles]*systray.MenuItem
	pastCapturePaths [maxLogFiles]string
	mNoPastCaptures  *systray.MenuItem
	mOpenExportsDir  *systray.MenuItem
	pastCaptureSlotC = make(chan int, 32)
	clearFlowsDoneC  = make(chan error, 4)
	harExportDoneC   = make(chan harExportOutcome, 4)
	harExporting     bool
	clearingFlows    bool
)

// Track cert state for click handler
var (
	certInstalled bool
	certTrusted   bool
)

func main() {
	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetTitle("⚡")
	systray.SetTooltip("mitmproxy Controller")

	logDiagInfo("app", "mitmproxy-controller started (os=%s arch=%s data_dir=%s)", runtime.GOOS, runtime.GOARCH, getControllerDataDirectory())

	if err := initProfiles(); err != nil {
		fmt.Printf("Failed to initialize profiles: %v\n", err)
		logDiagError("profiles", "failed to initialize profiles: %v", err)
	}

	mStatus = systray.AddMenuItem("Status: Checking...", "Current status")
	mStatus.Disable()

	systray.AddSeparator()

	mStartMitm = systray.AddMenuItem("Start mitmproxy", "Start mitmproxy process")
	mStopMitm = systray.AddMenuItem("Stop mitmproxy", "Stop mitmproxy process")

	systray.AddSeparator()

	mEnableProxy = systray.AddMenuItem("Enable System Proxy", "Route traffic through mitmproxy")
	mDisableProxy = systray.AddMenuItem("Disable System Proxy", "Disable system proxy")

	systray.AddSeparator()

	mProfiles = systray.AddMenuItem("Service Profile", "Select active service profile")
	syncProfileSubmenu()
	mEditProfile = systray.AddMenuItem("Edit Active Profile", "Open active service profile file")
	mOpenScripts = systray.AddMenuItem("Open Active Scripts Folder", "Open folder for active profile scripts")

	systray.AddSeparator()

	mViewFlows = systray.AddMenuItem("View Flows (Web UI)", "Open mitmweb interface in browser")
	mClearFlows = systray.AddMenuItem("Clear Flows", "Clear live flows in mitmweb (like DevTools Clear; raw .mitm log is preserved)")
	mExportHar = systray.AddMenuItem("Export Flows as HAR", "Export current live flows to ~/Downloads as .har (respects Clear Flows)")
	mPastCaptures = systray.AddMenuItem("Export Past Capture as HAR", "Convert a saved .mitm session in logs/ to ~/Downloads as .har")
	initPastCapturesSubmenu()
	mRevealLogs = systray.AddMenuItem("Reveal Flow Logs Folder", "Open folder containing captured .mitm flow logs")
	mOpenDiagLog = systray.AddMenuItem("Open Diagnostics Log", "Open diagnostics.log with app warnings, errors, and action history")
	mRevealDiagLog = systray.AddMenuItem("Reveal Diagnostics Log", "Highlight diagnostics.log in Finder / File Explorer")
	mOpenMitmHome = systray.AddMenuItem("Open mitmproxy Home Folder", "Open ~/.mitmproxy folder in file manager")
	mEditConfig = systray.AddMenuItem("Edit mitmproxy Config", "Open ~/.mitmproxy/config.yaml in your default editor")

	systray.AddSeparator()

	mInstallCert = systray.AddMenuItem("Install CA Certificate", "Install mitmproxy CA cert for HTTPS interception")
	mRemoveCert = systray.AddMenuItem("Remove CA Certificate", "Remove mitmproxy CA cert from system")
	mSimulators = systray.AddMenuItem("Booted Simulators", "Install and trust mitmproxy CA cert on a booted simulator")
	syncBootedSimulatorSubmenu()
	mEmulators = systray.AddMenuItem("Booted Emulators", "Manage booted Android emulators (CA install requires Google APIs/userdebug AVD; proxy works on all emulators)")
	syncBootedEmulatorSubmenu()
	mPhysical = systray.AddMenuItem("Physical Devices (LAN: Off)", "Configure and verify proxy & CA trust on physical iPhone and Android devices")
	initPhysicalDevicesSubmenu()

	// Start async background pollers so devicectl, adb physical inspection, and mitmweb telemetry never block the tray loop.
	startMobileTelemetryPoller()
	startIOSDevicePoller()
	startAndroidPhysicalPoller()
	appMobileSetupServer.mu.Lock()
	appMobileSetupServer.onHostStateHook = func() {
		select {
		case hostRefreshC <- struct{}{}:
		default:
		}
	}
	appMobileSetupServer.mu.Unlock()

	systray.AddSeparator()

	mRefresh := systray.AddMenuItem("Refresh Status", "Refresh current status")

	systray.AddSeparator()

	mQuit := systray.AddMenuItem("Quit", "Quit the app")

	// Update status initially
	updateStatus()

	// Single goroutine handles both periodic polling and menu clicks
	// This ensures thread-safe access to systray UI
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				updateStatus()

			case <-mStartMitm.ClickedCh:
				disableAllActions()
				msg := startMitmproxy()
				logDiagActionMessage("mitm", msg)
				mStatus.SetTitle(msg)
				updateStatus()

			case <-mStopMitm.ClickedCh:
				disableAllActions()
				msg := stopMitmproxy()
				logDiagActionMessage("mitm", msg)
				if hasManagedAndroidUSBProxies() {
					mStatus.SetTitle(msg + " — disabling Android USB proxy…")
					go func() {
						if cleaned := cleanupConnectedAndroidUSBProxies("mitmproxy_stopped"); cleaned > 0 {
							physicalResultC <- physicalActionOutcome{
								Kind:      "android_usb_cleanup",
								Message:   fmt.Sprintf("Auto-disabled Android USB proxy (%d device(s))", cleaned),
								Component: "android-physical",
							}
						}
					}()
				} else {
					mStatus.SetTitle(msg)
				}
				updateStatus()

			case <-mEnableProxy.ClickedCh:
				disableAllActions()
				msg := enableProxy()
				logDiagActionMessage("proxy", msg)
				mStatus.SetTitle(msg)
				updateStatus()

			case <-mDisableProxy.ClickedCh:
				disableAllActions()
				msg := disableProxy()
				logDiagActionMessage("proxy", msg)
				mStatus.SetTitle(msg)
				updateStatus()

			case profileID := <-profileSelectionC:
				msg := applyProfileSelection(profileID)
				logDiagActionMessage("profiles", msg)
				mStatus.SetTitle(msg)
				updateStatus()

			case <-mEditProfile.ClickedCh:
				profilePath := selectedProfilePath()
				if profilePath == "" {
					logDiagWarn("profiles", "edit profile requested but no active profile file found")
					mStatus.SetTitle("No active profile file found")
					continue
				}
				if err := openFile(profilePath); err != nil {
					logDiagError("profiles", "failed to open profile %q: %v", profilePath, err)
					mStatus.SetTitle(fmt.Sprintf("Failed to open profile: %v", err))
					continue
				}
				mStatus.SetTitle("Opened active profile")

			case <-mOpenScripts.ClickedCh:
				scriptsDir, err := ensureSelectedProfileScriptsFolder()
				if err != nil {
					logDiagError("profiles", "failed to prepare scripts folder: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to prepare scripts folder: %v", err))
					continue
				}
				if err := revealInFileManager(scriptsDir); err != nil {
					logDiagError("profiles", "failed to open scripts folder %q: %v", scriptsDir, err)
					mStatus.SetTitle(fmt.Sprintf("Failed to open scripts folder: %v", err))
					continue
				}
				mStatus.SetTitle("Opened scripts folder")

			case <-mViewFlows.ClickedCh:
				if isWebUIAvailable() {
					if err := openURL(getWebUIURL()); err != nil {
						logDiagError("app", "failed to open Web UI URL: %v", err)
					}
				}

			case <-mClearFlows.ClickedCh:
				if clearingFlows || harExporting {
					continue
				}
				clearingFlows = true
				mClearFlows.Disable()
				mExportHar.Disable()
				setTransientStatus("Clearing live flows…")
				updateStatus()
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), mitmwebHTTPTimeout)
					defer cancel()
					clearFlowsDoneC <- clearLiveFlowsWithClient(ctx, defaultMitmwebClient())
				}()

			case err := <-clearFlowsDoneC:
				clearingFlows = false
				if err != nil {
					setTransientStatus("Failed to clear flows — see diagnostics.log")
				} else {
					setTransientStatus("Cleared live flows (raw .mitm log preserved)")
				}
				updateStatus()

			case <-mExportHar.ClickedCh:
				if harExporting || clearingFlows {
					continue
				}
				_, webCompatible := selectedProfileCompatibility()
				liveWebUI := isWebUIAvailable() && webCompatible
				activeLog := getCurrentLogPath()
				logsDirectory := getLogsDirectory()
				exportsDir := getHarExportsDirectory()

				harExporting = true
				setTransientStatus("Exporting flows to HAR…")
				updateStatus()

				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), harConvertTimeout)
					defer cancel()
					res, err := exportCurrentFlowsWithClient(ctx, defaultMitmwebClient(), liveWebUI, activeLog, logsDirectory, exportsDir)
					harExportDoneC <- harExportOutcome{res: res, err: err, fromLive: liveWebUI}
				}()

			case slotIdx := <-pastCaptureSlotC:
				if slotIdx == -1 {
					exportsDir := getHarExportsDirectory()
					if err := revealInFileManager(exportsDir); err != nil {
						logDiagError("har", "failed to open exports folder %q: %v", exportsDir, err)
						setTransientStatus(fmt.Sprintf("Failed to open exports folder: %v", err))
					} else {
						logDiagInfo("har", "opened exports folder %q", exportsDir)
						setTransientStatus("Opened Downloads folder")
					}
					updateStatus()
					continue
				}
				if harExporting || clearingFlows || slotIdx < 0 || slotIdx >= len(pastCapturePaths) {
					continue
				}
				sourcePath := pastCapturePaths[slotIdx]
				if sourcePath == "" {
					continue
				}
				exportsDir := getHarExportsDirectory()
				harExporting = true
				setTransientStatus("Exporting past capture to HAR…")
				updateStatus()

				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), harConvertTimeout)
					defer cancel()
					res, err := exportPastCaptureToHar(ctx, sourcePath, exportsDir)
					harExportDoneC <- harExportOutcome{res: res, err: err, fromLive: false}
				}()

			case outcome := <-harExportDoneC:
				harExporting = false
				switch {
				case errors.Is(outcome.err, errNoFlowsToExport):
					if outcome.fromLive {
						setTransientStatus("No flows in current view to export")
					} else {
						setTransientStatus("No captured flows to export")
					}
				case errors.Is(outcome.err, errMitmdumpMissing):
					setTransientStatus("HAR export failed: mitmdump not found in PATH")
				case outcome.err != nil:
					setTransientStatus("HAR export failed — see diagnostics.log")
				default:
					if revealErr := revealFileInFileManager(outcome.res.OutputPath); revealErr != nil {
						logDiagError("har", "exported HAR %q but failed to reveal in file manager: %v", outcome.res.OutputPath, revealErr)
					}
					filename := filepath.Base(outcome.res.OutputPath)
					if outcome.res.Source == "live-fallback" {
						setTransientStatus("Exported HAR (from saved log): " + filename)
					} else {
						setTransientStatus("Exported HAR: " + filename)
					}
				}
				updateStatus()

			case <-mRevealLogs.ClickedCh:
				if err := ensureLogsDir(); err != nil {
					logDiagError("app", "failed to prepare flow logs folder: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to prepare logs folder: %v", err))
					continue
				}
				if err := revealInFileManager(getLogsDirectory()); err != nil {
					logDiagError("app", "failed to reveal logs folder: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to open logs folder: %v", err))
				}

			case <-mOpenDiagLog.ClickedCh:
				diagPath, err := ensureDiagnosticsLogExists()
				if err != nil {
					logDiagError("app", "failed to prepare diagnostics log: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to prepare diagnostics log: %v", err))
					continue
				}
				if err := openFile(diagPath); err != nil {
					logDiagError("app", "failed to open diagnostics log %q: %v", diagPath, err)
					mStatus.SetTitle(fmt.Sprintf("Failed to open diagnostics log: %v", err))
					continue
				}
				mStatus.SetTitle("Opened diagnostics.log")

			case <-mRevealDiagLog.ClickedCh:
				diagPath, err := ensureDiagnosticsLogExists()
				if err != nil {
					logDiagError("app", "failed to prepare diagnostics log: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to prepare diagnostics log: %v", err))
					continue
				}
				if err := revealFileInFileManager(diagPath); err != nil {
					logDiagError("app", "failed to reveal diagnostics log %q: %v", diagPath, err)
					mStatus.SetTitle(fmt.Sprintf("Failed to reveal diagnostics log: %v", err))
					continue
				}
				mStatus.SetTitle("Revealed diagnostics.log")

			case <-mOpenMitmHome.ClickedCh:
				mitmHomeDir, err := ensureMitmHomeDirectoryExists()
				if err != nil {
					logDiagError("app", "failed to prepare mitmproxy home: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to prepare mitmproxy home: %v", err))
					continue
				}
				if err := revealInFileManager(mitmHomeDir); err != nil {
					logDiagError("app", "failed to open mitmproxy home %q: %v", mitmHomeDir, err)
					mStatus.SetTitle(fmt.Sprintf("Failed to open mitmproxy home: %v", err))
					continue
				}
				mStatus.SetTitle("Opened ~/.mitmproxy")

			case <-mEditConfig.ClickedCh:
				configPath, err := ensureMitmConfigExists()
				if err != nil {
					logDiagError("app", "failed to prepare config.yaml: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to prepare config: %v", err))
					continue
				}
				if err := openFile(configPath); err != nil {
					logDiagError("app", "failed to open config.yaml %q: %v", configPath, err)
					mStatus.SetTitle(fmt.Sprintf("Failed to open config: %v", err))
					continue
				}
				mStatus.SetTitle("Opened config.yaml")

			case <-mInstallCert.ClickedCh:
				var msg string
				if certInstalled && !certTrusted {
					msg = trustCACertificate()
				} else {
					msg = installCACertificate()
				}
				logDiagActionMessage("cert", msg)
				mStatus.SetTitle(msg)
				updateStatus()

			case <-mRemoveCert.ClickedCh:
				msg := removeCACertificate()
				logDiagActionMessage("cert", msg)
				mStatus.SetTitle(msg)
				updateStatus()

			case simulatorUDID := <-simulatorSelectionC:
				disableAllActions()
				msg := installAndTrustCACertificateOnSimulator(simulatorUDID)
				if isActionFailureMessage(msg) {
					logDiagError("simulator", "udid=%s: %s", simulatorUDID, msg)
				} else {
					logDiagInfo("simulator", "udid=%s: %s", simulatorUDID, msg)
				}
				setTransientStatus(msg)
				updateStatus()

			case action := <-emulatorActionC:
				disableAllActions()
				var (
					msg string
					err error
				)
				switch action.Kind {
				case "install_cert":
					msg, err = installAndTrustCACertificateOnEmulator(action.Serial)
				case "enable_proxy":
					msg, err = enableEmulatorProxy(action.Serial)
				case "disable_proxy":
					msg, err = disableEmulatorProxy(action.Serial)
				case "reboot":
					msg, err = rebootEmulator(action.Serial)
				default:
					err = fmt.Errorf("unknown emulator action: %s", action.Kind)
				}
				if err != nil {
					errMsg := err.Error()
					emulatorLastError[action.Serial] = errMsg
					logDiagError("emulator", "action=%s serial=%s failed: %s", action.Kind, action.Serial, errMsg)
					setTransientStatus("Error: " + errMsg)
				} else {
					delete(emulatorLastError, action.Serial)
					logDiagInfo("emulator", "action=%s serial=%s: %s", action.Kind, action.Serial, msg)
					setTransientStatus(msg)
				}
				updateStatus()

			case <-hostRefreshC:
				updateStatus()

			case act := <-physicalActionC:
				handlePhysicalDeviceAction(act)
				updateStatus()

			case out := <-physicalResultC:
				applyPhysicalActionOutcome(out)
				updateStatus()

			case <-mRefresh.ClickedCh:
				if err := loadProfilesFromDisk(); err != nil {
					logDiagError("profiles", "failed to refresh profiles: %v", err)
					mStatus.SetTitle(fmt.Sprintf("Failed to refresh profiles: %v", err))
				} else {
					syncProfileSubmenu()
				}
				triggerIOSDeviceRefresh()
				triggerAndroidPhysicalRefresh()
				updateStatus()

			case <-mQuit.ClickedCh:
				logDiagInfo("app", "mitmproxy-controller exiting")
				systray.Quit()
				return
			}
		}
	}()
}

func syncProfileSubmenu() {
	profiles := listProfiles()
	curSelected := getSelectedProfileID()
	visibleIDs := make(map[string]bool, len(profiles))

	for _, profile := range profiles {
		p := profile
		visibleIDs[p.ID] = true
		item, ok := profileItems[p.ID]
		if !ok {
			item = mProfiles.AddSubMenuItemCheckbox(p.Name, p.ID, p.ID == curSelected)
			profileItems[p.ID] = item
			wireProfileSelection(p.ID, item)
		} else {
			item.SetTitle(p.Name)
			item.Show()
		}

		if p.ID == curSelected {
			item.Check()
		} else {
			item.Uncheck()
		}
	}

	for id, item := range profileItems {
		if !visibleIDs[id] {
			item.Hide()
		}
	}
}

func syncBootedSimulatorSubmenu() {
	if mSimulators == nil {
		return
	}

	simulators, err := listBootedSimulators()
	if err != nil {
		logDiagOnce("simulator-list-error", "WARN", "simulator", "Unable to list booted iOS simulators: %v", err)
		mSimulators.SetTitle("Booted Simulators: Unavailable")
		mSimulators.Enable()
		hideSimulatorItems()
		if mNoSimulators == nil {
			mNoSimulators = mSimulators.AddSubMenuItem("Unable to list simulators", err.Error())
		} else {
			mNoSimulators.SetTitle("Unable to list simulators")
			mNoSimulators.SetTooltip(err.Error())
			mNoSimulators.Show()
		}
		mNoSimulators.Disable()
		return
	}
	clearDiagOnce("simulator-list-error")

	mSimulators.SetTitle(fmt.Sprintf("Booted Simulators (%d)", len(simulators)))
	mSimulators.Enable()

	if len(simulators) == 0 {
		hideSimulatorItems()
		if mNoSimulators == nil {
			mNoSimulators = mSimulators.AddSubMenuItem("No booted simulators", "Start an iOS simulator to install the CA certificate")
		} else {
			mNoSimulators.SetTitle("No booted simulators")
			mNoSimulators.SetTooltip("Start an iOS simulator to install the CA certificate")
			mNoSimulators.Show()
		}
		mNoSimulators.Disable()
		return
	}

	if mNoSimulators != nil {
		mNoSimulators.Hide()
	}

	visibleUDIDs := make(map[string]bool, len(simulators))
	for _, simulator := range simulators {
		s := simulator
		visibleUDIDs[s.UDID] = true
		title := fmt.Sprintf("Install & Trust CA: %s", s.DisplayName())
		if isSimulatorCACertificateKnownInstalled(s.UDID) {
			title = fmt.Sprintf("CA Certificate ✓ Installed: %s", s.DisplayName())
		}
		tooltip := fmt.Sprintf("Install mitmproxy CA certificate on simulator %s", s.UDID)

		item, ok := simulatorItems[s.UDID]
		if !ok {
			item = mSimulators.AddSubMenuItem(title, tooltip)
			simulatorItems[s.UDID] = item
			wireSimulatorSelection(s.UDID, item)
		} else {
			item.SetTitle(title)
			item.SetTooltip(tooltip)
			item.Show()
			item.Enable()
		}
	}

	for udid, item := range simulatorItems {
		if !visibleUDIDs[udid] {
			item.Hide()
		}
	}
}

func hideSimulatorItems() {
	for _, item := range simulatorItems {
		item.Hide()
	}
}

func wireSimulatorSelection(udid string, menuItem *systray.MenuItem) {
	go func() {
		for range menuItem.ClickedCh {
			select {
			case simulatorSelectionC <- udid:
			default:
			}
		}
	}()
}

func syncBootedEmulatorSubmenu() {
	if mEmulators == nil {
		return
	}

	discovery, err := discoverAdbTargets()
	if err != nil {
		logDiagOnce("emulator-adb-error", "WARN", "emulator", "Unable to query adb devices: %v", err)
		mEmulators.SetTitle("Booted Emulators: Unavailable")
		mEmulators.Enable()
		hideEmulatorItems()
		hideEmulatorNoticeItems()
		setEmulatorStatusPlaceholder("Unable to query adb devices", err.Error())
		return
	}
	clearDiagOnce("emulator-adb-error")

	emulators := discovery.Emulators
	mEmulators.SetTitle(fmt.Sprintf("Booted Emulators (%d)", len(emulators)))
	mEmulators.Enable()

	if len(emulators) == 0 {
		hideEmulatorItems()
		msg := "No booted Android emulators"
		tip := "Start an Android emulator (Google APIs / userdebug image for CA install; Play Store images support proxy only)"
		if adbPath() == "" {
			logDiagOnce("emulator-adb-missing", "WARN", "emulator", "adb not found in PATH or standard Android SDK locations")
			msg = "adb not found — install Android platform-tools"
			tip = "Install Android SDK platform-tools or set ANDROID_HOME / ANDROID_SDK_ROOT"
		} else {
			clearDiagOnce("emulator-adb-missing")
		}
		setEmulatorStatusPlaceholder(msg, tip)
	} else {
		clearDiagOnce("emulator-adb-missing")
		if mNoEmulators != nil {
			mNoEmulators.Hide()
		}
	}

	certAvailable := mitmproxyCertExists()
	expectedProxy := emulatorProxyTarget()
	visibleSerials := make(map[string]bool, len(emulators))
	for _, emulator := range emulators {
		e := emulator
		visibleSerials[e.Serial] = true

		menu, ok := emulatorItems[e.Serial]
		if !ok {
			menu = &emulatorMenu{
				root: mEmulators.AddSubMenuItem(e.DisplayName(), fmt.Sprintf("Actions for emulator %s", e.Serial)),
			}
			menu.info = menu.root.AddSubMenuItem("Checking emulator capabilities...", "Android build type and supported features")
			menu.info.Disable()
			menu.lastError = menu.root.AddSubMenuItem("", "Last emulator action error")
			menu.lastError.Disable()
			menu.lastError.Hide()
			menu.installCert = menu.root.AddSubMenuItem("Install & Trust CA Certificate", "Install mitmproxy CA cert into the emulator's system trust store")
			menu.enableProxy = menu.root.AddSubMenuItem("Enable Emulator Proxy", "Point this emulator's HTTP proxy at the host mitmproxy")
			menu.disableProxy = menu.root.AddSubMenuItem("Disable Emulator Proxy", "Clear this emulator's HTTP proxy setting")
			menu.reboot = menu.root.AddSubMenuItem("Reboot Emulator", "Soft-reboot this emulator via adb reboot")
			emulatorItems[e.Serial] = menu
			wireEmulatorAction(e.Serial, "install_cert", menu.installCert)
			wireEmulatorAction(e.Serial, "enable_proxy", menu.enableProxy)
			wireEmulatorAction(e.Serial, "disable_proxy", menu.disableProxy)
			wireEmulatorAction(e.Serial, "reboot", menu.reboot)
		} else {
			menu.root.Show()
		}

		state := getEmulatorState(e.Serial)
		menu.root.SetTitle(state.RootTitle(e.DisplayName()))
		menu.root.SetTooltip(state.CapabilitiesTooltip())

		if state.BuildKnown && !state.CanRoot() {
			logDiagOnce("emulator-noroot:"+e.Serial, "WARN", "emulator", "%s is a non-rootable %s build (API %s); CA cert install unavailable, proxy only", e.DisplayName(), state.BuildType, state.APILevel)
		} else {
			clearDiagOnce("emulator-noroot:" + e.Serial)
		}

		menu.info.SetTitle(state.CapabilitiesSummary())
		menu.info.SetTooltip(state.CapabilitiesTooltip())
		menu.info.Disable()

		if errMsg := emulatorLastError[e.Serial]; errMsg != "" {
			menu.lastError.SetTitle("⚠ " + truncateMenuText(errMsg, 72))
			menu.lastError.SetTooltip(errMsg)
			menu.lastError.Disable()
			menu.lastError.Show()
		} else {
			menu.lastError.Hide()
		}

		switch {
		case state.CertInstalled:
			menu.installCert.SetTitle("CA Certificate ✓ Installed (re-apply after reboot)")
			menu.installCert.SetTooltip("Installed in-memory via tmpfs (+ Chrome user store). Click to re-apply; rebooting clears the system CA. Restart open apps if TLS errors persist.")
			menu.installCert.Enable()
		case !state.CanRoot():
			menu.installCert.SetTitle("Install CA Cert — Unavailable (Play Store / user build)")
			menu.installCert.SetTooltip("Google Play / user images block adb root and cannot trust system CAs. Use a Google APIs (userdebug) AVD instead; global HTTP proxy still works.")
			menu.installCert.Disable()
		case !certAvailable:
			menu.installCert.SetTitle("Install CA Cert — Start mitmproxy first")
			menu.installCert.SetTooltip("CA cert (~/.mitmproxy/mitmproxy-ca-cert.pem) not found yet. Start mitmproxy once to generate it.")
			menu.installCert.Disable()
		default:
			menu.installCert.SetTitle("Install & Trust CA Certificate")
			menu.installCert.SetTooltip("Installs mitmproxy CA via tmpfs (+ Conscrypt APEX on API 34+ and Chrome user store). No -writable-system needed; cleared on reboot.")
			menu.installCert.Enable()
		}

		if state.ProxyEnabled && state.ProxyValue == expectedProxy {
			menu.enableProxy.SetTitle(fmt.Sprintf("Proxy ✓ Enabled (%s)", expectedProxy))
			menu.enableProxy.SetTooltip("Emulator global http_proxy is pointing at host mitmproxy")
			menu.enableProxy.Disable()
			menu.disableProxy.SetTitle("Disable Emulator Proxy")
			menu.disableProxy.SetTooltip("Clears global http_proxy (:0)")
			menu.disableProxy.Enable()
		} else if state.ProxyEnabled {
			menu.enableProxy.SetTitle(fmt.Sprintf("Set Proxy to %s (currently %s)", expectedProxy, truncateMenuText(state.ProxyValue, 24)))
			menu.enableProxy.SetTooltip(fmt.Sprintf("Replace current http_proxy (%s) with host mitmproxy (%s)", state.ProxyValue, expectedProxy))
			menu.enableProxy.Enable()
			menu.disableProxy.SetTitle("Disable Emulator Proxy")
			menu.disableProxy.SetTooltip(fmt.Sprintf("Clear current global http_proxy (%s)", state.ProxyValue))
			menu.disableProxy.Enable()
		} else {
			menu.enableProxy.SetTitle(fmt.Sprintf("Enable Emulator Proxy (%s)", expectedProxy))
			menu.enableProxy.SetTooltip("Routes emulator HTTP/HTTPS traffic to host mitmproxy via 10.0.2.2 (works on both userdebug and Play Store emulators)")
			menu.enableProxy.Enable()
			menu.disableProxy.SetTitle("Disable Emulator Proxy")
			menu.disableProxy.SetTooltip("Global http_proxy is currently off")
			menu.disableProxy.Disable()
		}

		if state.CertInstalled {
			menu.reboot.SetTitle("Reboot Emulator (clears system CA)")
			menu.reboot.SetTooltip("Soft-reboot via adb reboot. Note: rebooting clears the in-memory tmpfs system CA; re-run Install & Trust CA Certificate afterward.")
		} else {
			menu.reboot.SetTitle("Reboot Emulator")
			menu.reboot.SetTooltip("Soft-reboot this emulator via adb reboot")
		}
		menu.reboot.Enable()
	}

	for serial, menu := range emulatorItems {
		if !visibleSerials[serial] {
			menu.root.Hide()
			delete(emulatorLastError, serial)
			clearDiagOnce("emulator-noroot:" + serial)
		}
	}

	syncEmulatorNoticeItems(discovery)
}

func setEmulatorStatusPlaceholder(title, tooltip string) {
	if mNoEmulators == nil {
		mNoEmulators = mEmulators.AddSubMenuItem(title, tooltip)
	} else {
		mNoEmulators.SetTitle(title)
		mNoEmulators.SetTooltip(tooltip)
		mNoEmulators.Show()
	}
	mNoEmulators.Disable()
}

func syncEmulatorNoticeItems(discovery AdbDiscovery) {
	if len(discovery.OfflineEmulators) > 0 {
		list := formatDeviceListTooltip(discovery.OfflineEmulators)
		logDiagOnce("emulator-offline", "WARN", "emulator", "Starting/offline Android emulator(s): %s", list)
		title := fmt.Sprintf("Starting/offline emulators (%d) — wait for boot", len(discovery.OfflineEmulators))
		tip := fmt.Sprintf("Not ready yet: %s", list)
		if mOfflineEmulators == nil {
			mOfflineEmulators = mEmulators.AddSubMenuItem(title, tip)
		} else {
			mOfflineEmulators.SetTitle(title)
			mOfflineEmulators.SetTooltip(tip)
			mOfflineEmulators.Show()
		}
		mOfflineEmulators.Disable()
	} else {
		clearDiagOnce("emulator-offline")
		if mOfflineEmulators != nil {
			mOfflineEmulators.Hide()
		}
	}

	if len(discovery.PhysicalDevices) > 0 {
		list := formatDeviceListTooltip(discovery.PhysicalDevices)
		clearDiagOnce("emulator-physical-devices")
		title := fmt.Sprintf("Physical Android devices (%d) — See Physical Devices menu", len(discovery.PhysicalDevices))
		tip := fmt.Sprintf("Connected: %s. Manage USB proxy (adb reverse), CA cert push, and live verification under Physical Devices.", list)
		if mPhysicalDevices == nil {
			mPhysicalDevices = mEmulators.AddSubMenuItem(title, tip)
		} else {
			mPhysicalDevices.SetTitle(title)
			mPhysicalDevices.SetTooltip(tip)
			mPhysicalDevices.Show()
		}
		mPhysicalDevices.Disable()
	} else {
		clearDiagOnce("emulator-physical-devices")
		if mPhysicalDevices != nil {
			mPhysicalDevices.Hide()
		}
	}
}

func hideEmulatorNoticeItems() {
	if mOfflineEmulators != nil {
		mOfflineEmulators.Hide()
	}
	if mPhysicalDevices != nil {
		mPhysicalDevices.Hide()
	}
}

func hideEmulatorItems() {
	for _, menu := range emulatorItems {
		menu.root.Hide()
	}
}

func wireEmulatorAction(serial, kind string, menuItem *systray.MenuItem) {
	go func() {
		for range menuItem.ClickedCh {
			select {
			case emulatorActionC <- emulatorAction{Serial: serial, Kind: kind}:
			default:
			}
		}
	}()
}

func setTransientStatus(message string) {
	transientStatus = message
	transientStatusUntil = time.Now().Add(15 * time.Second)
}

func wireProfileSelection(id string, menuItem *systray.MenuItem) {
	go func() {
		for range menuItem.ClickedCh {
			select {
			case profileSelectionC <- id:
			default:
			}
		}
	}()
}

func applyProfileSelection(profileID string) string {
	if profileID == getSelectedProfileID() {
		return fmt.Sprintf("Service profile already selected: %s", selectedProfileName())
	}

	if err := setSelectedProfile(profileID); err != nil {
		return fmt.Sprintf("Failed to select profile: %v", err)
	}

	curSelected := getSelectedProfileID()
	for id, item := range profileItems {
		if id == curSelected {
			item.Check()
		} else {
			item.Uncheck()
		}
	}

	name := selectedProfileName()
	if isMitmproxyRunning() {
		stopResult := stopMitmproxy()
		startResult := startMitmproxy()
		return fmt.Sprintf("Profile %s applied (%s, %s)", name, stopResult, startResult)
	}

	return fmt.Sprintf("Selected profile: %s", name)
}

func onExit() {
	// Stop accepting new HTTP/tray mutations and drain any in-flight ADB ops BEFORE
	// performing final controller-managed Android USB proxy cleanup.
	androidShuttingDown.Store(true)
	appMobileSetupServer.Stop()
	stopMobileTelemetryPoller()
	stopIOSDevicePoller()
	stopAndroidPhysicalPoller()
	drainAndroidDeviceOps(4 * time.Second)
	cleanupConnectedAndroidUSBProxies("app_exit")
}

func disableAllActions() {
	mStartMitm.Disable()
	mStopMitm.Disable()
	mEnableProxy.Disable()
	mDisableProxy.Disable()
	if mClearFlows != nil {
		mClearFlows.Disable()
	}
	if mExportHar != nil {
		mExportHar.Disable()
	}
	if mPastCaptures != nil {
		mPastCaptures.Disable()
	}
	if mSimulators != nil {
		mSimulators.Disable()
	}
	if mEmulators != nil {
		mEmulators.Disable()
	}
	if mPhysical != nil {
		mPhysical.Disable()
	}
}

func updateStatus() {
	mitmRunning := isMitmproxyRunning()
	proxyEnabled := isProxyEnabled()
	profileName := selectedProfileName()
	proxyCompatible, webCompatible := selectedProfileCompatibility()
	warnings := selectedProfileWarnings()
	loadWarnings := profileLoadWarnings()

	// Update status text and icon
	var statusText string
	if mitmRunning && proxyEnabled {
		systray.SetTitle("🟢")
		statusText = "mitmproxy: Running | Proxy: Enabled"
	} else if mitmRunning {
		systray.SetTitle("🟡")
		statusText = "mitmproxy: Running | Proxy: Disabled"
	} else if proxyEnabled {
		systray.SetTitle("🟠")
		statusText = "mitmproxy: Stopped | Proxy: Enabled"
	} else {
		systray.SetTitle("⚫")
		statusText = "mitmproxy: Stopped | Proxy: Disabled"
	}
	statusText = fmt.Sprintf("%s | Profile: %s", statusText, profileName)
	if len(warnings) > 0 {
		statusText = fmt.Sprintf("%s | Warnings: %d", statusText, len(warnings))
		logDiagOnce("profile-active-warnings", "WARN", "profiles", "Active profile %q warnings: %s", profileName, strings.Join(warnings, "; "))
	} else {
		clearDiagOnce("profile-active-warnings")
	}
	if len(loadWarnings) > 0 {
		statusText = fmt.Sprintf("%s | Profile load warnings: %d", statusText, len(loadWarnings))
		logDiagOnce("profile-load-warnings", "WARN", "profiles", "Profile load warnings: %s", strings.Join(loadWarnings, "; "))
	} else {
		clearDiagOnce("profile-load-warnings")
	}
	if transientStatus != "" {
		if time.Now().Before(transientStatusUntil) {
			statusText = transientStatus
		} else {
			transientStatus = ""
		}
	}
	mStatus.SetTitle(statusText)
	mProfiles.SetTitle(fmt.Sprintf("Service Profile: %s", profileName))
	syncBootedSimulatorSubmenu()
	syncBootedEmulatorSubmenu()
	syncPhysicalDevicesSubmenu()

	// Enable/disable menu items based on current state
	if mitmRunning {
		mStartMitm.Disable()
		mStopMitm.Enable()
	} else {
		mStartMitm.Enable()
		mStopMitm.Disable()
	}

	if !proxyCompatible {
		mEnableProxy.Disable()
		mDisableProxy.Disable()
	} else if proxyEnabled {
		mEnableProxy.Disable()
		mDisableProxy.Enable()
	} else {
		mEnableProxy.Enable()
		mDisableProxy.Disable()
	}

	// View Flows only available when mitmweb is running
	if isWebUIAvailable() && webCompatible {
		mViewFlows.Enable()
	} else {
		mViewFlows.Disable()
	}

	syncHarMenuItems(mitmRunning, webCompatible)

	// Update cert menu items based on installation and trust status
	certInstalled = isCertInstalled()
	certTrusted = isCertTrusted()

	if certTrusted {
		mInstallCert.SetTitle("CA Certificate ✓ Trusted")
		mInstallCert.Disable()
		mRemoveCert.Enable()
	} else if certInstalled {
		mInstallCert.SetTitle("Trust CA Certificate")
		mInstallCert.Enable()
		mRemoveCert.Enable()
	} else {
		mInstallCert.SetTitle("Install CA Certificate")
		mInstallCert.Enable()
		mRemoveCert.Disable()
	}
}

func startMitmproxy() string {
	return startMitm()
}

func stopMitmproxy() string {
	return stopMitm()
}

func enableProxy() string {
	err := enableSystemProxy()
	if err != nil {
		return fmt.Sprintf("Failed to enable proxy: %v", err)
	}
	return "Proxy enabled"
}

func disableProxy() string {
	err := disableSystemProxy()
	if err != nil {
		return fmt.Sprintf("Failed to disable proxy: %v", err)
	}
	return "Proxy disabled"
}

func initPastCapturesSubmenu() {
	if mPastCaptures == nil {
		return
	}
	mNoPastCaptures = mPastCaptures.AddSubMenuItem("No captured sessions yet", "Start mitmproxy to capture HTTP/HTTPS flows")
	mNoPastCaptures.Disable()

	for i := 0; i < maxLogFiles; i++ {
		slot := mPastCaptures.AddSubMenuItem("", "Convert this .mitm session to HAR")
		slot.Hide()
		pastCaptureSlots[i] = slot
		wirePastCaptureSlot(i, slot)
	}

	mOpenExportsDir = mPastCaptures.AddSubMenuItem("Open Downloads Folder", "Open the default HAR export folder in Finder / File Explorer")
	wirePastCaptureSlot(-1, mOpenExportsDir)
}

func wirePastCaptureSlot(slotIdx int, menuItem *systray.MenuItem) {
	go func() {
		for range menuItem.ClickedCh {
			select {
			case pastCaptureSlotC <- slotIdx:
			default:
			}
		}
	}()
}

func syncHarMenuItems(mitmRunning, webCompatible bool) {
	if mClearFlows == nil || mExportHar == nil || mPastCaptures == nil {
		return
	}

	liveWebUI := isWebUIAvailable() && webCompatible
	mitmdumpFound := findMitmdumpBinary() != ""
	if !mitmdumpFound {
		logDiagOnce("har-mitmdump-missing", "WARN", "har", "mitmdump not found in PATH; HAR export actions disabled")
	} else {
		clearDiagOnce("har-mitmdump-missing")
	}

	sessions := listCaptureSessions(getLogsDirectory(), getCurrentLogPath(), mitmRunning, maxLogFiles)
	latestNonEmpty, hasNonEmpty := latestNonEmptyCaptureSession(sessions)

	// 1. Clear Flows
	switch {
	case clearingFlows:
		mClearFlows.SetTitle("Clearing Flows…")
		mClearFlows.SetTooltip("Clearing live flows in mitmweb")
		mClearFlows.Disable()
	case harExporting:
		mClearFlows.SetTitle("Clear Flows")
		mClearFlows.SetTooltip("Wait for HAR export to finish")
		mClearFlows.Disable()
	case liveWebUI:
		mClearFlows.SetTitle("Clear Flows")
		mClearFlows.SetTooltip("Clear live flows in mitmweb (like DevTools Clear; raw .mitm log is preserved)")
		mClearFlows.Enable()
	default:
		mClearFlows.SetTitle("Clear Flows")
		if mitmRunning && !webCompatible {
			mClearFlows.SetTooltip("Disabled: active profile overrides default mitmweb host/port/password")
		} else {
			mClearFlows.SetTooltip("Requires running mitmweb")
		}
		mClearFlows.Disable()
	}

	// 2. Primary Export HAR action
	switch {
	case harExporting:
		mExportHar.SetTitle("Exporting HAR…")
		mExportHar.SetTooltip("Converting captured flows to HAR in ~/Downloads")
		mExportHar.Disable()
	case clearingFlows:
		mExportHar.SetTitle("Export Flows as HAR")
		mExportHar.SetTooltip("Wait for Clear Flows to finish")
		mExportHar.Disable()
	case !mitmdumpFound:
		mExportHar.SetTitle("Export Flows as HAR — mitmdump not found")
		mExportHar.SetTooltip("Install mitmproxy (mitmdump) on PATH to export HAR files")
		mExportHar.Disable()
	case liveWebUI:
		mExportHar.SetTitle("Export Flows as HAR")
		mExportHar.SetTooltip("Export current live mitmweb flows to ~/Downloads as .har (respects Clear Flows)")
		mExportHar.Enable()
	case hasNonEmpty:
		mExportHar.SetTitle(fmt.Sprintf("Export Latest Capture as HAR (%s)", formatByteSize(latestNonEmpty.SizeBytes)))
		mExportHar.SetTooltip(fmt.Sprintf("Convert %s to ~/Downloads as .har", latestNonEmpty.Filename))
		mExportHar.Enable()
	default:
		mExportHar.SetTitle("Export Flows as HAR — No captures yet")
		mExportHar.SetTooltip("Start mitmproxy and capture traffic first")
		mExportHar.Disable()
	}

	// 3. Past Captures submenu
	if harExporting || clearingFlows {
		mPastCaptures.Disable()
	} else {
		mPastCaptures.Enable()
	}

	now := time.Now()
	if len(sessions) == 0 {
		if mNoPastCaptures != nil {
			mNoPastCaptures.Show()
			mNoPastCaptures.Disable()
		}
	} else if mNoPastCaptures != nil {
		mNoPastCaptures.Hide()
	}

	for i := 0; i < maxLogFiles; i++ {
		slot := pastCaptureSlots[i]
		if slot == nil {
			continue
		}
		if i >= len(sessions) {
			pastCapturePaths[i] = ""
			slot.Hide()
			continue
		}
		s := sessions[i]
		pastCapturePaths[i] = s.Path
		slot.SetTitle(formatCaptureSessionLabel(s, now))
		slot.Show()
		if s.SizeBytes == 0 {
			slot.SetTooltip(fmt.Sprintf("%s has no captured flows yet", s.Filename))
			slot.Disable()
		} else if !mitmdumpFound {
			slot.SetTooltip("mitmdump not found in PATH")
			slot.Disable()
		} else {
			if s.IsLive {
				slot.SetTooltip(fmt.Sprintf("Export full unfiltered live session log (%s) to ~/Downloads as .har", s.Filename))
			} else {
				slot.SetTooltip(fmt.Sprintf("Convert %s to ~/Downloads as .har", s.Filename))
			}
			slot.Enable()
		}
	}

	if mOpenExportsDir != nil {
		exportsDir := getHarExportsDirectory()
		if filepath.Base(exportsDir) == "Downloads" {
			mOpenExportsDir.SetTitle("Open Downloads Folder")
		} else {
			mOpenExportsDir.SetTitle("Open HAR Exports Folder")
		}
		mOpenExportsDir.SetTooltip(fmt.Sprintf("Open %s in Finder / File Explorer", exportsDir))
		mOpenExportsDir.Enable()
	}
}
