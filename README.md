# DefendTClod

> An application-level kill switch for Windows that restricts selected programs to an approved public IP address and trusted network interface.

**Version 0.4.0** · Windows 10/11 · Rust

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
- A session-local activity log for public IP changes and protection events.
- Independent Windows Service with crash recovery managed by the Windows Service Control Manager (SCM).
- Automatic recovery following a critical engine error, unexpected interface termination, or service crash: close protected processes, then remove DefendTClod filters.
- Tracking of observed process descendants and WFP policy extension for discovered application-local helper executables.
- System tray operation with a native dark menu, styled to match DefendTClod.
- Safe tray exit that closes protected applications before removing their protection rules and saves the disabled state.
- Explicit shutdown of background monitoring and notification processes during application exit.
- An emergency command for removing DefendTClod protection rules.

## Quick start

### Requirements

- Windows 10 or Windows 11, x64.
- A VPN that provides a Windows tunnel network adapter, such as a WireGuard, OpenVPN, or TUN adapter.
- Administrator privileges for WFP management and system event monitoring.

### Configuration

1. Open `DefendTClod.exe` and approve the Windows UAC prompt.
2. Connect your VPN to the desired server.
3. Open **Profiles** and create or select a profile.
4. Under **Trusted VPN adapter**, select the network interface used by your VPN. The dropdown provides the adapter description.
5. Enter the approved public IP address or select **Use current IP**. This action checks the address through the selected adapter.
6. Select **Add application** to add the executables you want to protect. If Claude Desktop is running, **Find Claude** can detect it for you.
7. Select **Save changes**.
8. Open **Overview** and turn on protection. On first use, the elevated application installs the service in Windows Program Files and configures automatic recovery.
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
| **Settings** | Manage notifications, inspect Windows network event and ETW status, view WFP information, and open the profiles folder. |

The active profile and executable list can be edited while protection is disabled. This keeps the saved profile and installed system rules consistent.

### System tray

- Click the window's close or minimize button to hide it. Network and process monitoring continue in the background.
- Double-click the tray icon, or right-click it and select **Open DefendTClod**, to restore the window.
- Select **Exit** from the tray menu to quit DefendTClod. When protection is active, it first revokes temporary network permits, terminates the protected applications, verifies that their processes have closed, and removes the protection rules. It saves the disabled state before quitting.
- If a protected process cannot be terminated or rule cleanup fails, the application stays open, reports the error, and retries cleanup. It does not report a successful exit while cleanup remains pending.

Turning off the **Protection** toggle removes the protection rules while leaving running applications open. To keep protection active, hide the window in the tray.

## How protection works

### 1. Enabling protection

1. The desktop application saves the selected profile and submits it to the Windows Service. The service records the active profile before installing persistent filters.
2. It installs persistent default-deny WFP filters for the selected executables at the IPv4 and IPv6 ALE Auth Connect and ALE Auth Receive/Accept layers.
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

### 5. VPN recovery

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

| Mechanism | Version 0.4.0 configuration |
| --- | --- |
| Windows network events | Event-driven processing of network changes. |
| Routine public IP fallback check | 2 seconds after the previous request completes. |
| Retry after the first matching IP | 150 ms before the next confirmation attempt. |
| HTTPS request timeout | 2 seconds. |
| IP observation freshness | Less than 5 seconds. |
| Fallback process termination while blocked | 75 ms watchdog interval, plus ETW events. |
| Protection worker wait while access is allowed | Up to 250 ms, with earlier wake-up on system events. |
| Process list refresh in the UI | Approximately 1 second. |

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

The configuration includes the profile list, selected profile index, protection state, and notification preference. Each profile stores its name, approved IP address, executable paths, and trusted adapter identifier. The **Activity** log is kept in memory and resets when the application session ends.

Version 0.1.0 profiles load with an empty adapter field. The trusted interface must be selected manually.

## Recovery

Protection runs in a Windows Service installed at `%ProgramFiles%\DefendTClod\DefendTClod.Service.exe`. Service registration and the active protection journal are stored under the DefendTClod service registry key. The GUI submits requests through an administrator/System-restricted registry key. The service opens when protection is enabled; Windows also starts it on boot so an interrupted recovery can be completed.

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

Run the tests from an elevated terminal because the executable includes an administrator manifest:

```powershell
cargo test --release --locked
$env:DEFENDTCLOD_TEST_SERVICE_EXE = (Resolve-Path .\target\release\defendtclod.exe).Path
cargo test --release --locked -- --ignored --test-threads=1 --skip elevated_surfshark_disconnect
```

The elevated tests require that no DefendTClod service is already installed. They install and remove a temporary service and exercise disposable executable copies. Run the optional manual VPN test only on a test system with Surfshark connected:

```powershell
cargo test --release --locked -- --ignored --nocapture --test-threads=1 elevated_surfshark_disconnect
```

Disconnect and reconnect the VPN when the test prints its instructions. The test compares public IP responses without logging the actual addresses. It uses public IP verification endpoints and disposable executables; it does not protect or terminate the user's normal applications.

### Verification results for 0.4.0

| Test | Result |
| --- | --- |
| Unit tests, including process-tree termination | 8 passed |
| Windows network event subscriptions and ETW delivery | Passed |
| WFP blocking, trusted-interface policy, helper extension, and rule removal | Passed |
| Automatic recovery after forced GUI-controller termination | ~202 ms |
| Normal tray-style service exit and immediate restart | Passed |
| SCM-triggered recovery after forced service termination | 1.61–2.11 s |
| Surfshark WireGuard disconnect: network event to reported blocked status | ~71 ms |
| Surfshark WireGuard disconnect: network event to fixture process exit | ~228 ms |
| Public IP requests during the Surfshark test | 45 approved responses, 0 unapproved responses, 66 failed or blocked attempts |
| Surfshark reconnect to approved IP | Allowed |

These are observations from one Windows test session, rather than guaranteed response times. The blocked-status measurement includes service reporting latency. The public IP test exercises repeated new HTTPS connections, including IPv6 attempts; it does not establish zero packet leakage in every network transition or configuration.

## Limitations and roadmap

- WFP filters apply to executable identities. Observed application-local helper executables are added to the policy after discovery, and the same executable identity is filtered across its instances. A newly launched, previously unknown child may send traffic before discovery. Explicitly add known helper executable paths to the profile when network isolation is required from their first connection.
- Descendants are tracked using process identity and parent relationships, with a recovery journal. Processes that start and detach before observation, delegated traffic, external proxy processes, or system DNS requests require additional protection mechanisms.
- A VPN provider can change the external IP without producing a local Windows network event. Detection then depends on HTTPS verification.
- HTTP/SOCKS proxies and browser VPN extensions without a tunnel interface require a different design.
- Packet-level validation of existing TCP/UDP connections, repeated drop/reconnect scenarios, other VPN providers, and early-boot behavior remains future work.
- Recovery preserves blocking if protected-process termination cannot be confirmed. External firewall or VPN kill-switch rules are managed by their respective products.

## License

DefendTClod is licensed under the [MIT License](LICENSE).
