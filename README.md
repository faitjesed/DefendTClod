# DefendTClod

> An application-level kill switch for Windows that restricts selected programs to an approved public IP address and trusted network interface.

**Version 0.5.0 (Beta)** · Windows 10/11 · Rust

DefendTClod protects selected applications, such as Claude Desktop and ChatGPT, whenever their VPN connection cannot be verified. Users configure an approved public IP address, a trusted network adapter, and a list of executable files. DefendTClod installs Windows Filtering Platform (WFP) rules, listens for Windows network events, and terminates protected processes when the approved connection is lost.

## Table of contents

- [Features](#features)
- [Quick start](#quick-start)
- [Interface](#interface)
- [How protection works](#how-protection-works)
- [Statuses and timing](#statuses-and-timing)
- [Architecture](#architecture)
- [Local data and configuration](#local-data-and-configuration)
- [Recovery](#recovery)
- [Build and testing](#build-and-testing)
- [Verification results](#verification-results)
- [Remote established-flow test](#remote-established-flow-test)
- [Limitations and roadmap](#limitations-and-roadmap)
- [License](#license)

## Features

- Multiple profiles, each defining an approved public IP address, a trusted VPN adapter, and a list of executable files.
- Detection of running Claude Desktop processes and manual selection of any Windows executable.
- Public IP discovery through the selected network interface.
- System-level IPv4 and IPv6 connection filtering through WFP.
- Event-driven monitoring of route, network interface, and local IP address changes through the Windows IP Helper API.
- Process-start monitoring through Event Tracing for Windows (ETW), backed by a periodic process watchdog.
- Notifications when the approved IP address becomes unavailable or returns.
- A session-local activity log with exportable diagnostics, service reports, and measured WFP revocation duration.
- Independent Windows Service with crash recovery managed by the Windows Service Control Manager (SCM).
- Automatic recovery following a critical engine error, unexpected interface termination, or service crash: close protected processes, then remove DefendTClod filters.
- Tracking of observed process descendants and WFP policy extension for discovered application-local helper executables.
- System tray operation with a native dark menu and a color-coded protection status icon.
- Windows suspend/resume handling, machine-wide single-controller enforcement, and durable startup recovery.
- Package SID filters for WindowsApps, proactive version discovery, and automatic executable-path updates during active protection.
- Safe tray exit that closes protected applications before removing their protection rules and saves the disabled state.
- Explicit shutdown of background monitoring and notification processes during application exit.
- An emergency command for removing DefendTClod protection rules.

## Quick start

### Requirements

- Windows 10 or Windows 11, x64.
- A VPN that provides a Windows tunnel network adapter, such as a WireGuard, OpenVPN, or TUN adapter.
- Administrator privileges for WFP management and system event monitoring.

### Configuration

1. Run the Windows setup and open **DefendTClod** from the Start menu. If using the portable build, open `DefendTClod.exe` directly. Approve the Windows UAC prompt.
2. Connect your VPN to the desired server.
3. Open **Profiles** and create or select a profile.
4. Under **Trusted VPN adapter**, select the network interface used by your VPN. The dropdown provides the adapter description.
5. Enter the approved public IP address or select **Use current IP**. This action checks the address through the selected adapter.
6. Select **Add application** to add the executables you want to protect. If Claude Desktop is running, **Find Claude** can detect it for you.
7. Select **Save changes**.
8. Open **Overview** and turn on protection. On first use, the elevated application installs the service in Windows Program Files and configures automatic recovery. An idle service from an earlier release is updated when enabling protection.
9. Wait for **Protection active** and the **Allowed** network access status for the selected applications.

Profiles created in earlier versions require a trusted adapter. If protection is already active, turn it off before editing the profile, then turn it back on.

### Example profile

| Field | Example |
| --- | --- |
| Profile name | Work VPN |
| Approved IP | `203.0.113.42` |
| Trusted adapter | WireGuard Tunnel |
| Applications | `Claude.exe`, `ChatGPT.exe` |

The example IP address is reserved for documentation. Use your actual VPN public IP address when creating a profile.

## Interface

| Section | Purpose |
| --- | --- |
| **Overview** | Current and approved IP addresses, active profile, protection status, application list, and protection toggle. |
| **Profiles** | Create, select, and edit profiles, choose trusted adapters, and manage executable files. |
| **Activity** | View protection and public IP change events from the current session, with local timestamps, filters, and a clear-history action. |
| **Settings** | Manage notifications, inspect the protection engine, refresh application paths, export diagnostics, and open the profiles folder. |

The active profile and executable list can be edited while protection is disabled. This keeps the saved profile and installed system rules consistent.

### System tray

- Click the window's close or minimize button to hide it. Network and process monitoring continue in the background.
- Double-click the tray icon, or right-click it and select **Open DefendTClod**, to restore the window.
- The icon and tooltip indicate protection status: green for allowed, amber for verification, red for blocked or error, and gray for disabled.
- Select **Exit** from the tray menu to quit DefendTClod. When protection is active, it first revokes temporary network permits, terminates the protected applications, verifies that their processes have closed, and removes the protection rules. It saves the disabled state before quitting.
- If a protected process cannot be terminated or rule cleanup fails, the application stays open, reports the error, and retries cleanup. It does not report a successful exit while cleanup remains pending.

Turning off the **Protection** toggle removes the protection rules while leaving running applications open. To keep protection active, hide the window in the tray.

## How protection works

### 1. Enabling protection

1. The desktop application saves the selected profile and submits it to the Windows Service. The service records the active profile before installing persistent filters.
2. It installs persistent default-deny WFP filters for the selected executables and recognized WindowsApps package SIDs at the IPv4 and IPv6 ALE Auth Connect and ALE Auth Receive/Accept layers.
3. Temporary allow filters are withheld until the connection is verified.
4. The IP monitor confirms the external IP address through the trusted VPN adapter. Access requires two consecutive successful observations made after the blocking rules were installed and within the current network configuration generation.
5. Once verification succeeds, DefendTClod installs temporary WFP allow filters for the verified IP address family and trusted interface. Other connections remain blocked.

### 2. While the VPN is connected

Windows network events and the IP monitor continue to observe connectivity. WFP applies the policy to the identity of each selected executable and its network interface. Public IP probes confirm the VPN server's external address.

DefendTClod also installs dynamic WFP filters for its own verification HTTPS requests. These restrict the probes to the trusted interface and prevent accidental verification through another route. When protection is disabled, the displayed public IP is checked using the current ordinary connection.

### 3. VPN disconnection or route change

```mermaid
flowchart TD
    A[VPN disconnects or network route changes] --> B[Windows delivers a network event]
    A --> C[WFP checks the connection interface]
    C --> D[Connection through an untrusted interface is blocked]
    B --> E[DefendTClod invalidates the previous IP verification]
    E --> F[Temporary WFP allow filters are removed]
    F --> G[Protected processes are terminated]
    F --> H[Verify IP through the trusted adapter]
    H --> I{Two matching IP observations?}
    I -->|Yes| J[Restore temporary allow filters]
    I -->|No| K[Keep protection blocked]
```

System-level filtering provides the first layer of protection when a selected application attempts to connect through an untrusted interface. Process termination is handled separately after Windows delivers the relevant event or the watchdog runs.

An HTTP request that starts before a network change and finishes afterward cannot authorize the new connection. Every network change advances the network configuration generation, allowing the monitor to invalidate stale observations.

### 4. Relaunch attempts while blocked

ETW reports process-start events. The Windows Service checks full executable paths, tracks observed descendants, and terminates matching protected processes and their known descendants. Discovered helper executables within a selected application directory are added to the WFP policy. The fallback process watchdog runs at a 75 ms interval while protection is blocked. WFP continues enforcing the connection policy independently of process-termination timing.

### 5. Application updates

The protection service scans known package and Squirrel installation roots and detects version replacements on process events. It records new application paths in the active journal and installs their WFP filters while keeping the old blocks. WindowsApps profiles also use persistent package SID filters with interface-scoped permits, independent of the versioned executable path. The stable SID covers traffic that WFP attributes to that package identity. The GUI receives updated paths from the service.

When protection is inactive, recognized missing paths are refreshed at startup and before enabling protection. Unknown replacements require correction in the profile. A polling scan cannot guarantee interception of a new classic executable launched before discovery.

### 6. VPN recovery

When the trusted adapter becomes available again, DefendTClod checks the external IP address. Two current matching observations are required before temporary allow filters are restored. The user receives a notification and can relaunch the protected application.

### What happens when DefendTClod exits?

| Scenario | Behavior |
| --- | --- |
| Protection is turned off using the toggle | DefendTClod removes its protection rules. Running applications remain open. |
| The window is closed or minimized while protection is enabled | The window hides in the system tray and protection continues running. |
| Exit is selected from the system tray while protection is enabled | Protected applications are terminated, protection rules are removed, the disabled state is saved, and DefendTClod exits. If cleanup fails, the application stays open and reports the error. |
| Exit is selected while protection is disabled | DefendTClod closes without terminating the applications in the profile. |
| The desktop process crashes | The service detects that its controller exited, closes protected processes, removes protection filters, and stops. |
| The Windows Service crashes | Dynamic permissions disappear. The SCM runs an independent recovery command, which closes protected processes before removing persistent filters. |
| DefendTClod is opened again after recovery | The saved profiles remain available. Protection must be enabled again. |
| The VPN disconnects before the public IP has been rechecked | WFP blocks connections that fail the trusted-interface conditions. |
| Windows suspends or resumes | The service invalidates verification and requires fresh IP observations. |
| Windows restarts after interrupted protection | The service starts after BFE, completes journal-based recovery, and clears its filters. |

## Statuses and timing

### Application statuses

| Network access | Meaning |
| --- | --- |
| `Allowed` | The approved public IP and selected interface have been verified, and temporary WFP allow filters are installed. |
| `Blocked` | The connection is unverified, has changed, or is unavailable. Protection remains blocked. |
| `Checking` | Protection is being installed or verified. |
| `Error` | A network event subscription or protection rule operation failed. The protection status provides the reason. |
| `Unprotected` | Protection is disabled. |

The **Process** column displays `Running`, `Not detected`, or `Checking`. It reports whether Windows detects a process matching the full executable path. **Network access** displays DefendTClod's access decision. Other system policies or the remote service may still restrict a connection.

### Reaction timing

| Mechanism | Version 0.5.0 configuration |
| --- | --- |
| Windows network events | Event-driven processing of network changes. |
| Routine public IP fallback check | 2 seconds after the previous request completes. |
| Retry after the first matching IP | 150 ms before the next confirmation attempt. |
| HTTPS request timeout | 2 seconds. |
| IP observation freshness | Less than 5 seconds. |
| Fallback process termination while blocked | 75 ms watchdog interval, plus ETW events. |
| Protection worker wait while access is allowed | Up to 250 ms, with earlier wake-up on system events. |
| Process list refresh in the UI | Approximately 1 second. |
| Application version scanning | Approximately 250 ms, in a background worker. |

These are scheduling intervals in the implementation. They are separate from measured process-exit latency or verified leak-prevention guarantees. A public IP change at the VPN provider without a local Windows network event is detected during the next HTTPS verification.

## Architecture

```mermaid
flowchart LR
    UI[egui UI] --> CFG[JSON profiles]
    UI --> IPC[Administrator-only registry IPC]
    IPC --> SVC[Windows Service]
    SVC --> CORE[Protection worker]
    SVC --> JOURNAL[Active profile and process journal]
    SCM[Service Control Manager] --> REC[Recovery command]
    JOURNAL --> REC
    REC --> WFP
    REC --> PROC
    WIN[Windows IP Helper events] --> CORE
    WIN --> MON[IP Monitor]
    MON --> CORE
    ETW[ETW process-start events] --> CORE
    CORE --> WFP[Windows Filtering Platform]
    CORE --> PROC[Process termination]
    WFP --> APP[Executable connection enforcement]
    CORE --> IPC
```

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | Platform selection, entry point, recovery command. |
| `src/app/mod.rs` | Application state, profile management and UI startup. |
| `src/app/ui.rs` | Graphical interface, statuses, activity and settings. |
| `src/core/config.rs` | Portable profile format and persistent configuration. |
| `src/core/network.rs` | Shared adapter model and synchronization of network/process events. |
| `src/core/ip_monitor.rs` | HTTPS verification, observation freshness and network generations. |
| `src/core/protection.rs` | Protection worker, fail-closed state transitions and process enforcement. |
| `src/platform/mod.rs` | Compile-time operating-system backend selection. |
| `src/platform/windows/service.rs` | SCM service entry point, protected IPC, service installation, active-process journal, and crash recovery. |
| `src/platform/windows/network.rs` | Windows IP Helper adapter enumeration and network event subscriptions. |
| `src/platform/windows/wfp.rs` | Windows Filtering Platform implementation. |
| `src/platform/windows/process_events.rs` | Windows ETW process-start notifications. |
| `src/platform/windows/processes.rs` | Windows executable identity and process management. |
| `src/platform/windows/legacy_firewall.rs` | Legacy firewall fallback, migration and notifications. |
| `src/platform/windows/desktop.rs` | Platform desktop integration, file paths, fonts, and time. |
| `src/platform/windows/instance.rs` | Single-instance enforcement and native messages. |
| `src/platform/windows/tray.rs` | Windows system tray icon, menu, and window visibility handling. |
| `build.rs` | Windows administrator manifest and application resources. |
| `assets/` | Application icon assets. |

Windows is the currently implemented backend. Future Linux and macOS implementations can supply an equivalent platform API while sharing the core and desktop UI.
### Technology stack

- Rust, stable MSVC toolchain.
- `eframe` and `egui` for the desktop interface.
- `windows-sys` for WFP, Windows IP Helper, ETW, SCM and registry access.
- `reqwest` and `rustls` for HTTPS.
- `sysinfo` for process enumeration and termination.
- `serde` and `serde_json` for configuration.
- `rfd` for selecting executable files.

### Public IP services

While protection is active, the address family is selected according to the approved public IP in the profile.

| Address family | Verification endpoints |
| --- | --- |
| IPv4 | `https://api.ipify.org`, `https://checkip.amazonaws.com` |
| IPv6 | `https://api6.ipify.org`, `https://api64.ipify.org` |

The requests use fresh HTTPS connections and bypass the system HTTP proxy. IPv4 verification alternates between two services, and IPv6 verification alternates between two ipify endpoints. If the external address cannot be confirmed, protected applications remain blocked. The verification services receive the public IP address from which the respective request is sent.

### Windows API reference

- [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform)
- [Application Layer Enforcement (ALE)](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)
- [ALE Reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)
- [NotifyRouteChange2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyroutechange2)
- [NotifyIpInterfaceChange](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyipinterfacechange)
- [NotifyUnicastIpAddressChange](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyunicastipaddresschange)
- [ETW Process Events](https://learn.microsoft.com/en-us/windows/desktop/ETW/process-v2)
- [Windows service recovery actions](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-sc_action)

## Local data and configuration

Profiles are stored locally at:

```text
%LOCALAPPDATA%\DefendTClod\profiles.json
```

The configuration includes the profile list, selected profile index, protection state, and notification preference. Each profile stores its name, approved IP address, executable paths, and trusted adapter identifier. The **Activity** log is kept in memory and resets when the application session ends. Settings can export a text diagnostic report with recent events, errors, service state, network generation, power transitions and the latest measured WFP permit revocation duration. It may include IP addresses and is written only to a user-selected file.

Version 0.1.0 profiles load with an empty adapter field. The trusted interface must be selected manually.

## Recovery

Protection runs in a Windows Service installed at `%ProgramFiles%\DefendTClod\DefendTClod.Service.exe`. Service registration and the active protection journal are stored under the DefendTClod service registry key. The GUI submits requests through an administrator/System-restricted registry key. The service opens when protection is enabled; Windows also starts it on boot after the Base Filtering Engine (BFE) so an interrupted recovery can be completed. The durable journal is flushed before persistent WFP rules are installed.

The recovery sequence is automatic when the controller exits unexpectedly or the protection engine reports a critical error. If the service process itself terminates unexpectedly, Windows Service Recovery executes `--service-recover` in a separate process.

1. Revoke temporary network permits and retain persistent blocking rules.
2. Close protected applications and observed descendants, including process identities recorded before a crash.
3. Confirm that the protected processes have exited.
4. Remove DefendTClod WFP filters and legacy firewall rules.
5. Report recovery to the desktop interface and terminate the service. When the interface is still running, it exits after reporting recovery.

A VPN disconnection is handled as an ordinary protection event. It keeps protection enabled and waits for the approved IP to return. If recovery cannot confirm process termination, blocking rules are retained until cleanup can succeed.

For normal use, turn off the Protection switch to release network restrictions without closing running applications. Select **Exit** in the tray to close protected applications and clear the rules before quitting.

The emergency command remains available as a backup from an elevated terminal, including when the window is unresponsive:

```powershell
.\DefendTClod.exe --reset-protection
```

The command stops the protection service, completes recovery, removes the application's own rules, and clears the saved protection flag. Profiles are preserved.

## Build and testing

Install Rust (stable MSVC) and Visual Studio Build Tools with the C++ development workload and Windows SDK. From the project directory:

```powershell
cargo build --release --locked
```

The compiled executable is located at `target\release\defendtclod.exe`.

### Windows installer

Run `powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build.ps1`
to build the x64 setup EXE in `target\installer`. The setup installs the app
in Program Files and adds a Start menu shortcut and a Windows Apps entry.
The protection service is installed when protection is first enabled.

To uninstall, exit DefendTClod from the tray and remove it from **Settings →
Apps**. The uninstaller runs protection recovery, removes the Windows service
and installed files, and preserves local profiles.

### Isolated integration tests

Run tests from an elevated terminal. The `integration-test` Cargo feature creates a separate test service, registry namespace, ETW session, WFP sublayer and firewall group. Use the normal build command above for distribution.

```powershell
cargo test --release --locked
cargo build --release --locked --features integration-test
$env:DEFENDTCLOD_TEST_SERVICE_EXE = (Resolve-Path .\target\release\defendtclod.exe).Path
cargo test --release --locked --features integration-test -- --ignored --nocapture --test-threads=1 --skip elevated_surfshark_disconnect --skip established_flow_fixture --skip elevated_reboot_
```

Manual Surfshark and sleep tests using the isolated build:

```powershell
$env:DEFENDTCLOD_TEST_CYCLES = "3"
$env:DEFENDTCLOD_TEST_SLEEP = "1"
cargo test --release --locked --features integration-test -- --ignored --nocapture --test-threads=1 elevated_surfshark_disconnect
```

Follow the printed disconnect, reconnect and sleep instructions. The test compares received public IPs without logging their actual values. For reboot recovery, run `elevated_reboot_prepare`, reboot manually, and run `elevated_reboot_verify` with the same test feature. The verifier checks automatic journal cleanup, absence of fixture filters and restored connection access, and removes the isolated service.

## Verification results

| Test | Result |
| --- | --- |
| Unit tests, including path resolution and tray icon creation | 13 passed |
| Windows network event and ETW subscriptions | Passed |
| Established IPv4/IPv6 TCP and UDP flows | Six local cycles passed; no post-revocation test payloads reached the receiver |
| WFP permit revocation | Approximately 0.57–0.98 ms in local tests |
| Connection restored after filter removal | Approximately 22–25 ms |
| Machine-wide controller lock | Exclusivity and reuse passed |
| GUI and SCM crash recovery | Passed, including stale process identity rejection and durable journal recovery |
| Idle service executable update | Passed |
| Three Surfshark network transitions | No unapproved IP responses observed; fixture termination 106–210 ms |
| Windows sleep and resume | Both power events received, fixture closed, approved VPN reverified |
| Actual Windows reboot | Automatic recovery removed fixture filters and restored the local TCP connection |
| Synthetic package SID and trusted-interface WFP filters | Installation and removal passed |
| Simulated Squirrel application update during active blocking | New EXE discovered, journaled and blocked before controlled launch |

These observations were collected on one Windows system with disposable fixtures. The established-flow test uses loopback sockets. The real VPN test exercises new HTTPS connections and includes IPv6 attempts. Reported status latency includes service reporting overhead. These results do not establish protection against every possible packet leak or network transition.

## Limitations and roadmap

- External testing of established remote TCP and UDP connections and switching between Wi-Fi networks remain pending because the necessary test infrastructure was unavailable. The remote test methodology is described below.
- Real Codex or Claude updates during active protection have yet to be verified. Synthetic package SID filters were accepted by WFP; first-packet protection for full-trust packaged processes remains configuration-dependent and unverified.
- Previously unknown classic executable paths may connect before the polling or ETW discovery mechanisms install their filters. Explicitly include known helper executables when their first connection must be protected. Delegated network traffic, external proxy processes, system DNS requests, and processes that detach before observation require further protection mechanisms.
- A VPN provider can change the external IP without a local Windows network event. Detection then depends on HTTPS verification.
- HTTP/SOCKS proxies and browser VPN extensions without a tunnel interface require a different design.
- Recovery preserves blocking if protected-process termination cannot be confirmed. External firewall or VPN kill switch policies are managed by their respective products.
- Desktop autostart and automatic activation of a saved protection profile are planned for a future release. The service's boot-time recovery is available in this release.

## Remote established-flow test

The optional local test harness uses two standalone Rust programs, `tests/remote-flow/receiver.rs` and `probe.rs`. The fixture sources may be excluded from the public repository. If available in your working copy, build the receiver on a controlled remote host and the probe on Windows:

```powershell
rustc -O tests/remote-flow/probe.rs -o remote-flow-probe.exe
```

On the receiver host, compile and run `receiver.rs` with an explicit bind address and port and a shared test token, for example `./receiver 0.0.0.0:38080 test-token`. Restrict access to the test port at the host firewall. The receiver logs the observed source IP, source port, protocol and sequence number for each probe payload.

Add the compiled probe executable to an isolated profile, verify the approved VPN, and run `remote-flow-probe.exe RECEIVER_IP:38080 test-token 60`. The probe holds one TCP connection and one UDP socket throughout the test. Disconnect and reconnect the VPN while capturing the receiver output. Check that the source IP of every received payload matches the approved VPN IP. The receiver and probe were smoke-tested over loopback (20 TCP and 20 UDP payloads received). A controlled remote host is still required for the actual external leak test.

## License

DefendTClod is licensed under the [MIT License](LICENSE).






