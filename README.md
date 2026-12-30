# mitmproxy-controller

A cross-platform **system tray** app for controlling [mitmproxy](https://mitmproxy.org/) and system proxy settings. Works on macOS (status menu) and Windows (system tray).

## UI

### macOS Tray Menu
![macOS Status Menu UI](assets/macos-ui-profiles.png)

### Web Flows UI (mitmweb)
![Web Flows UI](assets/web-flows-ui.png)

### Phone Setup Guide (QR & Live Verification)
![Phone Setup Guide](assets/phone-setup-guide.png)

*Windows tray screenshot coming soon.*

## Features

- **Start/Stop mitmproxy** - Launch or kill the mitmproxy process (uses mitmweb if available, falls back to mitmdump)
- **Enable/Disable System Proxy** - Configure system proxy to route traffic through mitmproxy (127.0.0.1:8899)
- **Service Profiles** - Select per-service addon/option overlays from tray (with restart-on-switch)
- **View Flows (Web UI)** - Open the authenticated `mitmweb` Web UI in your default browser (supports custom profile `web_host`/`web_port`/`web_password` overrides and detects running external `mitmweb` instances)
- **Clear Flows** - Clear `mitmweb`'s live flow list in-place (`POST /clear`, like Chrome DevTools' Clear button) without restarting the proxy or losing the raw `.mitm` log on disk
- **Reveal Flow Logs Folder** - Open the logs directory containing captured flow files (`.mitm`)
- **Open Diagnostics Log** - Open `diagnostics.log` in your default log viewer/editor (creates it if missing)
- **Reveal Diagnostics Log** - Highlight `diagnostics.log` in Finder / File Explorer alongside `diagnostics.log.1`, `profiles/`, `logs/`, and `state.json`
- **Open mitmproxy Home Folder** - Open `~/.mitmproxy` (creates it if missing)
- **Edit mitmproxy Config** - Open `~/.mitmproxy/config.yaml` (creates it if missing)
- **Install CA Certificate** - One-click installation of mitmproxy CA cert for HTTPS interception
- **Install CA Certificate on Booted Simulators** - Lists booted iOS simulators and installs/trusts the mitmproxy CA cert with `simctl`
- **Booted Android Emulators** - Lists booted Android emulators (via `adb`); per-emulator submenu to install & trust the CA cert into the system trust store, toggle the emulator's HTTP proxy at the host mitmproxy, and reboot the emulator
- **Physical Devices (iPhone & Android)** - Unified tray submenu with opt-in **Allow LAN Devices** (`0.0.0.0:8899` while keeping Web UI on `127.0.0.1`), local **Phone Setup Guide** (pure-Go QR code, raw `.pem`/`.crt` CA cert download + SHA-256 fingerprint check, live 3-step LAN + CA-trust HTTPS probe + `mitmweb` telemetry verification), live active client monitoring (`/flows` + `/events` TLS failure hints), macOS `xcrun devicectl` iPhone discovery & CA profile check, and 1-click USB proxy (`adb reverse`) + CA push for physical Android devices
- **Smart Menu Items** - Actions are disabled when not applicable (e.g., can't start if already running)
- **Auto-Refresh** - Status updates every 5 seconds via background polling
- **Manual Refresh** - "Refresh Status" menu item for immediate update
- **Status Indicator** - Tray icon shows current state:
  - 🟢 mitmproxy running + proxy enabled
  - 🟡 mitmproxy running + proxy disabled
  - 🟠 mitmproxy stopped + proxy enabled
  - ⚫ both off

## Prerequisites

- **macOS** or **Windows**
- [Go 1.23+](https://go.dev/dl/)
- [mitmproxy](https://mitmproxy.org/) installed and available in PATH
- *(Optional)* Android **platform-tools** on `PATH` (or `ANDROID_HOME` / `ANDROID_SDK_ROOT` set) — required only for the Booted Emulators features

## Install mitmproxy (Dependency)

```bash
# macOS
brew install mitmproxy

# Windows (using winget)
winget install -e --id mitmproxy.mitmproxy
```

## Install This App via Homebrew (macOS)

```bash
# one-time: add tap
brew tap jayshah123/tap

# install latest published version
brew install jayshah123/tap/mitmproxy-controller

# run
mitmproxy-controller

# upgrade later
brew upgrade jayshah123/tap/mitmproxy-controller
```

### Release Candidate (RC) Test Channel (macOS)

To test upcoming `-rc` pre-releases side-by-side with the stable channel (no `unlink`/`link` needed):

```bash
# install and run RC build alongside stable
brew install jayshah123/tap/mitmproxy-controller-rc
mitmproxy-controller-rc

# upgrade to a newer RC build
brew update && brew upgrade mitmproxy-controller-rc

# remove RC when done (stable mitmproxy-controller stays untouched)
brew uninstall mitmproxy-controller-rc
```

## Build

```bash
go build -o mitmproxy-controller
```

## Test

```bash
go test ./...
```

Unit tests cover pure-logic helpers: certificate `subject_hash_old` derivation, `adb devices` discovery parsing, emulator build capability/state parsing, CA install script generation, menu text formatting, diagnostics log rotation/deduplication, `mitmweb` URL/config resolution, external `mitmweb` process detection, and mocked `mitmweb` auth/`POST /clear`. Live E2E tests (`TestE2EMitmwebWebUIAndClearFlows`, `TestE2EMitmwebLiveTelemetryAndLANLoopbackCompat`) also exercise the real `mitmweb` binary end-to-end when installed (authenticated browser URL, proxy capture, `/flows` telemetry, `POST /clear`, and `diagnostics.log` entries). Platform-specific shell-outs (`networksetup`, `security`, `certutil`, `simctl`, `adb`, `osascript`) are exercised manually.

## Run

```bash
# macOS
./mitmproxy-controller

# Windows
mitmproxy-controller.exe
```

The app runs in the system tray (macOS: top-right, Windows: bottom-right).

## Service Profiles

Service profiles let you run different addons/options per target service while keeping a shared base config.

1. Profile files are stored at:
   - macOS: `~/Library/Application Support/mitmproxy-controller/profiles/`
   - Windows: `%APPDATA%\mitmproxy-controller\profiles\`
2. Active selection is stored in:
   - macOS: `~/Library/Application Support/mitmproxy-controller/state.json`
   - Windows: `%APPDATA%\mitmproxy-controller\state.json`
3. Base mitm config remains: `~/.mitmproxy/config.yaml`

Detailed UX, schema, and examples: [PROFILES_UX.md](PROFILES_UX.md)

## Folder Layout

```
mitmproxy-controller/
├── main.go                # Shared systray UI and menu handling
├── mitm.go                # Shared mitmproxy process control, random web password, LAN loopback guard addon + log management
├── mitm_darwin.go         # macOS process utilities (ps exact binary matching, graceful SIGINT)
├── mitm_darwin_test.go    # macOS unit tests for external mitmproxy/mitmweb process matching
├── mitm_windows.go        # Windows process utilities (GetExitCodeProcess, CTRL_BREAK, tasklist/taskkill)
├── proxy_darwin.go        # macOS proxy config (networksetup)
├── proxy_windows.go       # Windows proxy config (registry + WinINet)
├── cert_darwin.go         # macOS CA cert install (Keychain + security CLI)
├── cert_windows.go        # Windows CA cert install (certutil)
├── simulator_darwin.go    # macOS booted iOS simulator CA install (simctl keychain)
├── simulator_windows.go   # No-op simulator stubs on Windows
├── emulator.go            # Cross-platform Android emulator support (adb-based)
├── emulator_test.go       # Unit tests for subject_hash_old and display formatting
├── android_physical.go    # Cross-platform physical Android device support (adb reverse USB proxy, CA push)
├── ios_device.go          # Physical iOS/iPadOS devicectl JSON parsers & device models
├── ios_device_darwin.go   # macOS async xcrun devicectl poller & CA profile checks
├── ios_device_windows.go  # Windows no-op devicectl stubs
├── device_registry.go     # Unified thread-safe PhysicalDeviceRegistry (per-device reconciliation & verification)
├── mobile_lan.go          # LAN IP detection & streaming mitmweb /flows + /events live telemetry
├── mobile_qr.go           # Pure-Go ISO/IEC 18004 QR code SVG generator (EC Level M, V1-V6)
├── mobile_tls_probe.go    # Ephemeral in-memory CA-signed leaf cert for live HTTPS CA-trust verification
├── mobile_setup_server.go # Embedded HTTP/HTTPS Phone Setup Guide & live verification portal
├── physical_menu.go       # Unified Physical Devices systray submenu & async action handlers
├── mobile_devices_test.go # Unit + live E2E + simulator/emulator regression tests
├── clipboard_darwin.go    # macOS clipboard helper
├── clipboard_windows.go   # Windows clipboard helper
├── cmd_hide_darwin.go     # macOS no-op console-hiding stub
├── cmd_hide_windows.go    # Windows helper to hide console windows for background CLI calls
├── diagnostics.go         # Rotating diagnostics.log writer for warnings, errors, and action history
├── diagnostics_test.go    # Unit tests for diagnostics logger rotation and deduplication
├── profiles.go            # Service profile YAML discovery, state.json persistence & compatibility checks
├── mitmweb_client.go      # mitmweb auth & Clear Flows HTTP client
├── mitmweb_client_test.go # Unit + live E2E tests for Web UI config, auth, and Clear Flows
├── open_darwin.go         # macOS URL/file opening utilities (open command)
├── open_windows.go        # Windows URL/file opening utilities (rundll32/explorer)
├── go.mod                 # Go module definition
├── go.sum                 # Go dependencies lock
└── README.md
```

## How It Works

- Prefers **mitmweb** (web UI) if available, falls back to **mitmdump** (headless)
- Proxy listens on port **8899**, Web UI on port **8898**
- Flows are saved to `.mitm` files in `~/Library/Application Support/mitmproxy-controller/logs` (macOS) or `%APPDATA%\mitmproxy-controller\logs` (Windows)
- Diagnostics (warnings, errors, profile/simulator/emulator issues, and action outcomes) are written to `diagnostics.log` in `~/Library/Application Support/mitmproxy-controller/` (macOS) or `%APPDATA%\mitmproxy-controller\` (Windows), rotating to `diagnostics.log.1` at 2 MiB
- Keeps last 10 log files, automatically cleans up older ones
- Uses Go build tags for platform-specific code

### macOS
- Auto-detects active network interface via `route get default` → maps to service name
- Sets both HTTP and HTTPS proxy via `networksetup`

### Windows
- Configures proxy via Windows Registry (`HKCU\...\Internet Settings`)
- Calls WinINet API to notify applications of proxy changes
- App appears in the system tray (bottom-right)

## CA Certificate Management

For HTTPS interception, mitmproxy's CA certificate must be trusted by your system.

### Install & Trust

1. **Start mitmproxy** first (generates the CA cert in `~/.mitmproxy/`)
2. Click **"Install CA Certificate"** from the menu
3. **macOS**: Prompts for admin password, installs to System Keychain with SSL trust
4. **Windows**: Uses `certutil` to add to user's Root certificate store
5. **Restart your browser** after installation

### Remove Certificate

Click **"Remove CA Certificate"** to uninstall from system trust store.
- **macOS**: Removes trust settings and deletes from System Keychain
- **Windows**: Deletes from Root store using SHA1 thumbprint

### Booted iOS Simulators

On macOS, the menu includes **"Booted Simulators"** when Xcode simulators are available. Expand it to see each booted simulator, then select one to install and trust the mitmproxy CA certificate in that simulator's root store.

The simulator install flow uses:

```bash
xcrun simctl keychain <simulator-udid> add-root-cert ~/.mitmproxy/mitmproxy-ca-cert.pem
```

After installation, the status row reports success and the simulator item changes to **"CA Certificate ✓ Installed"** for the current app session. Selecting it again reports that the certificate is already installed.

### Booted Android Emulators

When `adb` is available on `PATH` (or `ANDROID_HOME` / `ANDROID_SDK_ROOT` is set), the menu shows **"Booted Emulators (N)"** with a submenu per detected emulator. Each emulator's submenu has four actions:

| Action | What it does |
|--------|--------------|
| **Install & Trust CA Certificate** | Installs `~/.mitmproxy/mitmproxy-ca-cert.pem` into the emulator's system trust store via an in-memory `tmpfs` overlay over `/system/etc/security/cacerts` (and bind-mounted into `/apex/com.android.conscrypt/cacerts` across mount namespaces on Android 14+ / API 34+) with proper SELinux context, plus `/data/misc/user/0/cacerts-added` so both Android apps and Chrome (Chrome Root Store) trust it — no `-writable-system` or `adb remount` required |
| **Enable Emulator Proxy** | Runs `adb shell settings put global http_proxy 10.0.2.2:8899` — the emulator's special host-loopback alias points at your machine's mitmproxy |
| **Disable Emulator Proxy** | Clears the global proxy (`http_proxy :0`) |
| **Reboot Emulator** | `adb reboot` — note that rebooting clears the in-memory `tmpfs` system CA overlay; re-run **Install & Trust CA Certificate** after reboot |

The cert filename is derived in pure Go using OpenSSL's legacy `subject_hash_old` algorithm (MD5 of DER-encoded subject, first 4 bytes little-endian, hex-formatted), matching Android's lookup path exactly — no `openssl` binary required.

#### Target compatibility & limitations

| Target | System CA Install | Proxy Toggle (`10.0.2.2:8899`) | Notes |
|--------|:-----------------:|:------------------------------:|-------|
| **Google APIs / AOSP emulator (`userdebug` / `eng`)** | ✅ Yes | ✅ Yes | No `-writable-system` needed. System CA is an in-memory `tmpfs` overlay (re-apply after reboot); restart already-open apps if needed. Apps with custom SSL pinning still reject proxied traffic. |
| **Google Play Store emulator (`user` / production)** | ❌ No (`[No Root]`) | ✅ Yes | Google Play builds lock out `adb root`, so the **Install CA Cert** item is shown as unavailable/disabled in the submenu. Proxy toggle still works. |
| **Physical Android devices** | User CA (via **Physical Devices**) | ✅ 1-click USB (`adb reverse`) or Wi-Fi | Managed under **Physical Devices** (no root needed for USB proxy or User CA push; Chrome & debug apps with `network_security_config` trust User CAs; stock release apps on Android 7+ ignore User CAs without root). |

#### Menu indicators & error states

| State | Menu / Status Display |
|-------|-----------------------|
| `adb` not found | `"adb not found — install Android platform-tools"` |
| Emulator still booting / offline | `"Starting/offline emulators (N) — wait for boot"` |
| Physical Android device connected | `"Physical Android devices (N) — See Physical Devices menu"` |
| Google Play / `user` AVD | Submenu labeled `"<AVD> (<serial>) [No Root]"` with `"API <N> · Play Store / user · Proxy only (no root)"` and disabled CA install item |
| mitmproxy CA cert not generated yet | `"Install CA Cert — Start mitmproxy first"` (disabled until `~/.mitmproxy/mitmproxy-ca-cert.pem` exists) |
| Cert installed on emulator | `"CA Certificate ✓ Installed (re-apply after reboot)"` (checked live on the emulator) |
| Proxy enabled | `"Proxy ✓ Enabled (10.0.2.2:8899)"` (or shows active custom proxy if different) |
| Last action failed | Persists a disabled `"⚠ <error>"` item inside that emulator's submenu (full error in tooltip) until the next successful action or disconnect |

### Physical Devices (iPhone & Android)

The **Physical Devices** submenu provides a consistent, guided setup and live verification experience for physical iPhones and physical Android phones on both macOS and Windows:

- **Allow LAN Devices (`<LAN-IP>:8899`)** — opt-in persisted toggle (`state.json`) that binds mitmproxy's proxy listener to `0.0.0.0:8899` while keeping `mitmweb` (`127.0.0.1:8898`) strictly localhost-only with a random per-launch password. In LAN mode, an auto-loaded `lan_loopback_guard.py` addon blocks non-loopback LAN clients from proxying to host loopback services (`127.0.0.0/8`, `::1`, `localhost`, and DNS-rebound loopback names) or `mitmweb`, while mitmproxy's default `block_global` blocks public/global client IPs (note: CGNAT `100.64.0.0/10` ranges such as Tailscale may be rejected by older Python builds under `block_global`). Disable LAN mode on untrusted/public Wi-Fi networks.
- **Open Phone Setup Guide (QR & Verify)...** — starts an embedded local HTTP (`:8897`) + ephemeral CA-signed HTTPS probe (`:8896`) server and opens a desktop guide (isolated via a per-launch localhost session cookie + CSRF token) with:
  - **iPhone (iOS)** and **Android** tabs with tailored checklists, copyable `Server`/`Port`, a pure-Go scannable **QR code**, and the **CA SHA-256 fingerprint** to verify before trusting.
  - **Direct raw CA cert download** (`mitmproxy-ca-cert.pem` for iOS Safari / `mitmproxy-ca-cert.crt` for Android) over LAN **before** proxy settings are configured — no `.mobileconfig` needed and no `mitm.it` catch-22.
  - **Live 3-Step Verification** on both phone and desktop: `1. LAN Reachable ✓` → `2. CA Full-Trust ✓` (cryptographic HTTPS leaf-cert probe) → `3. Traffic Routing ✓` (`mitmweb` `/flows` & `/events` fresh probe nonce + TLS failure diagnostics).
- **Live Tray Status** — displays active mobile clients observed in `mitmweb` (`HTTPS ✓` vs `⚠ HTTPS Untrusted`), connected iPhones on macOS via async `xcrun devicectl` (including parallel CA profile checks when CoreDevice profile services are exposed), and connected physical Android devices via `adb` with **1-click USB Proxy** (`adb reverse tcp:8899` + `global http_proxy` — note that USB-reversed traffic arrives at mitmproxy as host loopback so local dev services are reachable, and disable before unplugging/rebooting), **Disable Device Proxy** (including automatic detection & recovery if a phone reboots/unplugs with a stale `127.0.0.1:8899` proxy), and **Push CA Cert to Downloads**. All views are backed by a unified per-device `PhysicalDeviceRegistry` keeping iOS and Android verification strictly isolated.

### Menu States

| Menu Item | State | Action |
|-----------|-------|--------|
| "Install CA Certificate" | Not installed | Click to install & trust |
| "Trust CA Certificate" | Installed, not trusted | Click to apply trust (macOS) |
| "CA Certificate ✓ Trusted" | Fully trusted | Disabled (complete) |
| "Remove CA Certificate" | Installed or trusted | Click to remove |

## Web Flows UI & Clear Flows

`mitmproxy-controller` puts `mitmweb`'s live Web Flows UI front and center:

- **View Flows (Web UI)** — opens the authenticated `mitmweb` browser UI immediately (via `open` on macOS and `rundll32` on Windows), automatically using the active profile's `web_host`/`web_port`/`web_password` overrides and detecting running external `mitmweb` instances (e.g., if the tray app restarts while `mitmweb` is still running). Wildcard hosts (`0.0.0.0` / `::`) are automatically mapped to `127.0.0.1` for local browser opening, and failures are reported both in the status row and `diagnostics.log`.
- **Clear Flows** — sends an authenticated `POST /clear` to `mitmweb`, clearing `mitmweb`'s live flow table immediately without restarting the proxy or dropping connections. Your raw `-w` `.mitm` capture file in `logs/` remains untouched.

## Diagnostics Log

`mitmproxy-controller` writes a persistent diagnostic log to its main application data folder so warnings, errors, and action outcomes aren't lost after transient tray status messages disappear:

- **macOS**: `~/Library/Application Support/mitmproxy-controller/diagnostics.log`
- **Windows**: `%APPDATA%\mitmproxy-controller\diagnostics.log`

### Viewing the log from the tray

- **Open Diagnostics Log** — opens `diagnostics.log` directly in your default viewer/editor (Console.app or text editor on macOS, Notepad/default `.log` handler on Windows).
- **Reveal Diagnostics Log** — highlights `diagnostics.log` in Finder / File Explorer so you can inspect it alongside rotated backups (`diagnostics.log.1`), `logs/`, `profiles/`, and `state.json`.

### Format, rotation, and what gets logged

- **Line format**: `RFC3339 [LEVEL] [component] message` (levels: `INFO`, `WARN`, `ERROR`; components: `app`, `mitm`, `proxy`, `profiles`, `cert`, `simulator`, `emulator`, `webui`, `mobile`).
- **Auto-rotation**: Rotates to `diagnostics.log.1` when the file reaches **2 MiB**.
- **Deduplication**: Repeated warnings observed during the 5-second background poll (such as a non-rootable Play Store AVD, connected physical devices, missing `adb`, or profile load warnings) are logged once per state change instead of spamming the log.
- **Recorded events**: App startup/exit, mitmproxy start/stop, system proxy toggle, profile load/active warnings and switches, **View Flows (Web UI)** & **Clear Flows** outcomes, host CA cert install/trust/remove, iOS simulator listing/install outcomes, Android emulator capability warnings, physical device notices, and emulator CA/proxy/reboot outcomes.

## Notes

- **macOS**: Proxy and certificate configuration may require admin privileges
- **Windows**: No admin required for per-user proxy/certificate settings
- Visit `mitm.it` in browser to verify traffic is routing through mitmproxy

## Cross-Compilation

```bash
# Build for Windows (x64) from macOS/Linux
GOOS=windows GOARCH=amd64 go build -o mitmproxy-controller.exe

# Build for macOS (Apple Silicon) from Windows/Linux
GOOS=darwin GOARCH=arm64 go build -o mitmproxy-controller
```

## Commit Message Lint

Conventional commits are enforced in CI and can be enforced locally before each commit.

```bash
# one-time setup for local commit-msg hook
./scripts/setup-git-hooks.sh
```

Local enforcement uses:
- `.githooks/prepare-commit-msg` for early checks when message is pre-populated (`-m`, merge, squash, template)
- `.githooks/commit-msg` as final strict validation before commit is created

Accepted examples:
- `feat: add profile switcher`
- `fix(proxy): handle empty network service`
- `refactor(ui)!: simplify menu refresh path`

## License

MIT
