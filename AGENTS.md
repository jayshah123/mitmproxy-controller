# Agent Instructions

## Project Summary

Cross-platform system tray app for controlling mitmproxy and system proxy settings. Built with Go + systray. Works on macOS (status menu) and Windows (system tray).

## Tech Stack

- **Language**: Go 1.23+
- **UI**: getlantern/systray (cross-platform system tray)
- **Platforms**: macOS (status menu) + Windows (system tray)

## Folder Layout

```
├── main.go             # Shared systray UI and menu handling
├── mitm.go             # Shared mitmproxy process control, random web password, LAN loopback guard addon + log management
├── mitm_darwin.go      # macOS process utilities (ps exact binary matching, graceful SIGINT)
├── mitm_darwin_test.go # macOS unit tests for external mitmproxy process matching
├── mitm_windows.go     # Windows process utilities (GetExitCodeProcess, CTRL_BREAK, tasklist/taskkill)
├── proxy_darwin.go     # macOS proxy config (networksetup)
├── proxy_windows.go    # Windows proxy config (registry + WinINet)
├── cert_darwin.go      # macOS CA cert install (Keychain + security CLI)
├── cert_windows.go     # Windows CA cert install (certutil)
├── simulator_darwin.go # macOS booted iOS simulator CA install (simctl keychain)
├── simulator_windows.go # No-op simulator stubs on Windows
├── emulator.go         # Cross-platform Android emulator support (adb-based)
├── emulator_test.go    # Unit tests for subject_hash_old and DisplayName
├── android_physical.go # Cross-platform physical Android device support (adb reverse USB proxy, CA push)
├── ios_device.go       # Physical iOS/iPadOS devicectl JSON parsers & device models
├── ios_device_darwin.go  # macOS async xcrun devicectl poller & CA profile checks
├── ios_device_windows.go # Windows no-op devicectl stubs
├── device_registry.go  # Unified thread-safe PhysicalDeviceRegistry (per-device reconciliation & platform-scoped verification)
├── mobile_lan.go       # LAN IP detection & streaming mitmweb /flows + /events live telemetry
├── mobile_qr.go        # Pure-Go ISO/IEC 18004 QR code SVG generator (EC Level M, V1-V6)
├── mobile_tls_probe.go # Ephemeral in-memory CA-signed leaf cert for live HTTPS CA-trust verification
├── mobile_setup_server.go # Embedded HTTP/HTTPS Phone Setup Guide & live verification portal
├── physical_menu.go    # Unified Physical Devices systray submenu & async action handlers
├── mobile_devices_test.go # Unit + live E2E + simulator/emulator regression tests
├── clipboard_darwin.go / clipboard_windows.go # Platform clipboard helpers
├── cmd_hide_darwin.go / cmd_hide_windows.go   # Hide console windows for background CLI calls on Windows
├── diagnostics.go      # Rotating diagnostics.log writer for warnings, errors, and action history
├── diagnostics_test.go # Unit tests for diagnostics logger
├── profiles.go         # Service profile YAML discovery, state.json persistence & compatibility checks
├── mitmweb_client.go      # mitmweb auth & Clear Flows HTTP client
├── mitmweb_client_test.go # Unit + live E2E tests for Web UI config, auth, and Clear Flows
├── open_darwin.go      # macOS URL/file opening (open command)
├── open_windows.go     # Windows URL/file opening (rundll32/explorer)
├── go.mod              # Go module definition
├── go.sum              # Go dependencies lock
└── README.md
```

## Commands

```bash
# Build
go build -o mitmproxy-controller

# Run
./mitmproxy-controller

# Test
go test ./...

# Tidy dependencies
go mod tidy
```

## Key Files

- `main.go` - Shared UI logic:
  - `onReady()` - Sets up systray menu items and wires top-level clicks through a buffered channel (`topMenuActionC`) so ticks/blocking main-thread updates never drop clicks
  - `applyMenuState()` - Caches title/tooltip/enabled state for Web UI items to avoid redundant synchronous main-thread dispatches on macOS
  - `startMitmproxy()` / `stopMitmproxy()` - Process control wrappers
  - `enableProxy()` / `disableProxy()` - System proxy wrappers
  - `updateStatus()` - Updates tray icon and status text

- `mitm.go` - Shared process control:
  - `startMitm()` / `stopMitm()` - Start/stop mitmweb/mitmdump process (with standard Homebrew/Windows binary path fallbacks)
  - `mitmWebConfig` / `getActiveWebConfig()` - Tracks active managed or externally detected `mitmweb` host/port/password config
  - `isMitmproxyRunning()` - Check if mitmproxy is running
  - `isWebUIAvailable()` / `getWebUIURL()` / `getWebUIBaseURL()` - Web UI availability, authenticated browser URL, and token-redacted base URL
  - `getLogsDirectory()` / `getCurrentLogPath()` - Log file management
  - Constants: `proxyHost` (127.0.0.1), `proxyPort` (8899), `webUIPort` (8898)

- `cert_darwin.go` / `cert_windows.go` - CA Certificate:
  - `isCertInstalled()` - Check if certificate is installed
  - `isCertTrusted()` - Check if certificate is trusted by system
  - `installCACertificate()` - Install and trust the CA cert
  - `trustCACertificate()` - Trust an already-installed cert (macOS)
  - `removeCACertificate()` - Remove cert from system trust store
  - `getMitmproxyCertPath()` - Path to mitmproxy CA cert
  - `getCertThumbprint()` - Get SHA1 thumbprint (Windows only)

- `open_darwin.go` / `open_windows.go` - Platform utilities:
  - `openURL()` - Open URL in default browser
  - `openFile()` - Open file in default viewer/editor
  - `revealInFileManager()` - Open folder in Finder/Explorer
  - `revealFileInFileManager()` - Highlight a specific file in Finder (`open -R`) / Explorer (`explorer.exe /select,`)

- `diagnostics.go` - Persistent diagnostics logging:
  - Writes timestamped `[INFO]` / `[WARN]` / `[ERROR]` entries to `diagnostics.log` in `getControllerDataDirectory()` (`~/Library/Application Support/mitmproxy-controller/diagnostics.log` on macOS, `%APPDATA%\mitmproxy-controller\diagnostics.log` on Windows)
  - Auto-rotates to `diagnostics.log.1` at 2 MiB; `logDiagOnce()` / `clearDiagOnce()` prevent 5-second poll loops from spamming repeated warnings
  - Accessible directly from the tray via **Open Diagnostics Log** and **Reveal Diagnostics Log**

- `mitmweb_client.go` - `mitmweb` HTTP Auth & Clear Flows:
  - `mitmwebClient` (`authenticatedSession` + `ClearFlows` via `POST /clear`) using stdlib `net/http` + `cookiejar`, authenticating via `/?token=<password>` (omitted when passwordless) and supplying double-submit `_xsrf` cookie + `X-XSRFToken` + `Origin`/`Sec-Fetch-Site: same-origin`
  - `clearLiveFlowsWithClient()` — logs `[webui]` actions to `diagnostics.log`
  - `terminateProcessGracefully()` in `mitm_darwin.go` sends `SIGINT` (2s grace) before `SIGKILL` so `-w` flushes cleanly on stop
  - `detectExternalMitmweb()` in `mitm_darwin.go` / `mitm_windows.go` detects running external `mitmweb` processes (preferring port `8898`) so **View Flows (Web UI)** remains usable even after restarting the controller

- `emulator.go` - Cross-platform Android emulator support (runs on macOS and Windows; `adb` does the cross-platform work):
  - `discoverAdbTargets()` / `listBootedEmulators()` - Parses `adb devices -l` into online emulators, offline/booting emulators, and unsupported physical devices (so the menu surfaces clear limitation notices)
  - `installAndTrustCACertificateOnEmulator(serial)` - `adb root` (verifying `id -u == 0`, catching Play Store production builds) → push cert to `/data/local/tmp/<hash>.0` → mount `tmpfs` over `/system/etc/security/cacerts` (preserving existing certs & SELinux context) → on Android 14+ (API 34+), bind-mount onto `/apex/com.android.conscrypt/cacerts` across init and all active mount namespaces via `nsenter` → also copy into `/data/misc/user/0/cacerts-added` for Chrome Root Store compatibility (no `-writable-system` or `adb remount` required)
  - `getEmulatorState(serial)` - Single `adb shell` check returning `EmulatorState` (live cert-installed, proxy state/value, API level, `ro.build.type`, and `ro.debuggable` for rootability capability messaging)
  - `enableEmulatorProxy(serial)` / `disableEmulatorProxy(serial)` - `adb shell settings put global http_proxy 10.0.2.2:<port>` and `:0` to clear
  - `isEmulatorProxyEnabled(serial)` / `isEmulatorCACertificateInstalled(serial)` - Live status helpers backed by `getEmulatorState`
  - `rebootEmulator(serial)` - `adb -s <serial> reboot`
  - `subjectHashOld(certPEM)` - Pure-Go reimplementation of OpenSSL's `-subject_hash_old` (MD5 of DER subject, first 4 bytes LE, hex) — matches Android's cacerts filename convention. Tested in `emulator_test.go`.
  - `adbPath()` - Finds `adb` from PATH or `ANDROID_HOME`/`ANDROID_SDK_ROOT` or standard SDK install paths
  - Constant: `androidEmulatorHostAlias` = `10.0.2.2` (special emulator → host loopback alias)

- `proxy_darwin.go` - macOS proxy:
  - `enableSystemProxy()` / `disableSystemProxy()` - via networksetup
  - `isProxyEnabled()` - Check proxy state
  - `getActiveNetworkService()` - Detects active network interface

- `proxy_windows.go` - Windows proxy:
  - `enableSystemProxy()` / `disableSystemProxy()` - via registry
  - `isProxyEnabled()` - Check registry ProxyEnable value
  - `notifyProxyChange()` - Calls WinINet API to refresh

## Status Icons

- 🟢 mitmproxy running + proxy enabled
- 🟡 mitmproxy running + proxy disabled  
- 🟠 mitmproxy stopped + proxy enabled
- ⚫ both off

## Important Implementation Details

- **Port**: Uses `8899` (not 8080, which conflicts with Jenkins and other services)
- **Headless mode**: Uses `mitmdump` instead of `mitmproxy` - the TUI version fails without a TTY in background/systray apps
- **Network detection**: Uses `route get default` to find active interface, then maps device (e.g., `en0`) to service name (e.g., `Wi-Fi`) via `networksetup -listallhardwareports`
- **Proxy state**: Must explicitly call `-setwebproxystate on` after setting proxy host/port
- **Process lifecycle**: Uses goroutine with `cmd.Wait()` to track when mitmdump exits and clear `mitmProcess`
- **Thread safety**: Single goroutine handles both ticker and menu clicks to ensure thread-safe UI access
- **Polling**: Status refreshes every 5 seconds to detect external changes
- **Smart menu**: Actions disabled during operations and when not applicable (prevents double-clicks)

## Conventions

- Multi-file app with platform-specific code via Go build tags
- System commands use `exec.Command` with proper error handling
- App runs as a background process in the macOS status menu
