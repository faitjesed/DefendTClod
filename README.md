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

The Windows service installs Windows Filtering Platform (WFP) blocking rules for the selected executable paths and recognized WindowsApps package identities. It grants temporary access on the trusted interface and verified IP address family after two matching public IP checks.

On a network change, the service revokes temporary permissions and requires fresh verification. It monitors protected process starts while access is blocked. After the approved connection is verified again, you can reopen the protected apps. If protection is interrupted by a crash or restart, recovery attempts to close protected processes before clearing the rules.

Closing or minimizing the window keeps the app in the system tray. Turning protection off removes its network restrictions and leaves the selected apps running. Choosing **Exit** from the tray closes protected apps before removing the rules.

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
