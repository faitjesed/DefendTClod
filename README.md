# DefendTClod

DefendTClod is a Windows kill switch for selected applications. It lets them connect only through the VPN adapter configured in their profile, after confirming the approved public IP address. If verification fails or Windows reports a network change, DefendTClod revokes network access and closes the protected processes.

**0.5.0 Beta · Windows 10/11 x64 · MIT**

## Install and configure

1. Download `DefendTClod-<version>-x64-Setup.exe` from the repository’s Releases page when a release is available, or [build it from source](#build-from-source).
2. Run the installer, then open **DefendTClod** from the Start menu and approve the Windows administrator prompt.
3. Connect your VPN. In **Profiles**, choose its **Trusted VPN adapter** and enter its expected public IP. **Use current IP** checks the address through the selected adapter.
4. Add the executables you want to protect and select **Save changes**. **Find Claude** can locate Claude Desktop while it is running.
5. Turn on protection in **Overview**. On first activation, Windows installs the protection service. Wait for **Protection active** and **Allowed** before launching an app you want to protect.

A VPN with a Windows tunnel adapter is required. WireGuard, OpenVPN and TUN adapters are typical examples.

## How protection works

### 1. Block first, then verify the VPN

When you enable protection, the Windows service saves a recovery record and installs persistent Windows Filtering Platform (WFP) rules for the selected executable paths and recognized WindowsApps package identities. These rules default to blocking IPv4 and IPv6 connections for the protected apps.

The service checks the public IP with fresh HTTPS requests restricted to the trusted VPN adapter. It requires two matching observations made after the blocking rules were installed and under the current network configuration. It then installs temporary permits scoped to the trusted interface and the approved IP address family.

### 2. Revoke access when the network changes

Windows reports changes to routes, interfaces and local IP addresses. The service invalidates the previous observations and revokes temporary permits. A verification request started before the change cannot authorize the new connection. WFP independently blocks connections that fail the trusted-interface condition while the service handles the event.

```mermaid
flowchart TD
    A[Windows reports a network change] --> B[Invalidate the previous IP verification]
    B --> C[Revoke temporary WFP permits]
    C --> D[Close protected processes]
    C --> E[Check the public IP through the trusted adapter]
    E --> F{Two fresh checks match the approved IP?}
    F -->|Yes| G[Restore temporary permits]
    F -->|No| H[Keep apps blocked and retry verification]
    H --> E
```

### 3. Handle relaunches and app updates

While access is blocked, the service listens for process starts through Event Tracing for Windows (ETW) and backs it up with a periodic process scan. It matches full executable paths, tracks observed descendants, and can extend WFP coverage to discovered helper executables in the application’s directory.

For recognized WindowsApps packages, WFP can match the package identity across versions. The service also looks for updated executable paths in supported installation layouts and updates its rules when it discovers a replacement. Once the approved VPN connection is verified again, you can reopen the protected apps.

### 4. Recover from an interruption

Persistent blocking rules survive a service crash, while the temporary permits disappear with the service’s WFP session. Windows Service Recovery can run cleanup in a separate process. The service also checks its recovery record on startup after an interrupted shutdown. Recovery closes the protected processes before clearing the blocking rules. If it cannot confirm that those processes have exited, the blocking rules stay in place.

| Action | Result |
| --- | --- |
| Close or minimize the window | The app stays in the system tray and protection continues. |
| Turn off protection | DefendTClod removes its rules and leaves the selected apps running. |
| Choose **Exit** from the tray | DefendTClod closes the protected apps, removes its rules, and exits after cleanup succeeds. |

## Limitations and privacy

- Protection applies to configured executable paths and recognized package identities. Include known network helper executables in the profile. A newly installed or replaced classic executable can connect before its path is discovered.
- Traffic handled by an external proxy, a separate app or system DNS can fall outside the protected identity. Browser VPN extensions and proxies without a Windows tunnel adapter are outside the supported setup.
- A VPN can change its public IP without producing a local network event. In that case, detection depends on the next IP check.
- IP verification uses HTTPS endpoints operated by ipify and AWS. They receive the public IP of the request. Profiles are stored in `%LOCALAPPDATA%\DefendTClod\profiles.json`. Exported diagnostics may contain IP addresses and executable paths.

## Uninstall and recovery

Exit DefendTClod from the tray, then uninstall it through **Settings → Apps**. The uninstaller runs protection cleanup, removes the Windows service and installed files, and keeps your profiles.

If normal cleanup is unavailable, run this command from an elevated PowerShell window in the folder containing the executable:

```powershell
.\DefendTClod.exe --reset-protection
```

This stops the protection service, removes DefendTClod’s rules and clears the saved protection flag.

## Build from source

Use the stable x64 Rust MSVC toolchain and Visual Studio Build Tools with **Desktop development with C++** and a Windows SDK.

```powershell
cargo build --release --locked
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build.ps1
```

The first command creates the portable executable at `target\release\defendtclod.exe`. The second creates the setup executable in `target\installer\` using the Windows .NET Framework C# compiler.

## License

[MIT](LICENSE)
