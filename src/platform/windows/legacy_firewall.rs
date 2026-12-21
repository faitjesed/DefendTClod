use super::{processes::normalized_path, wfp};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command},
};
fn powershell(script: &str) -> Command {
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let executable =
        Path::new(&system_root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(executable);
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
}

pub fn set_fallback_block(apps: &[PathBuf], blocked: bool) -> Result<(), String> {
    for path in apps {
        let rule_name = format!(
            "{}-{:x}",
            super::PRODUCT_NAMESPACE,
            Sha256::digest(normalized_path(path).as_bytes())
        );
        let script = if blocked {
            r#"$ErrorActionPreference='Stop'; $rule=Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -eq $env:DTC_RULE }; if ($null -eq $rule) { New-NetFirewallRule -Name $env:DTC_RULE -DisplayName 'DefendTClod application block' -Group $env:DTC_GROUP -Direction Outbound -Action Block -Profile Any -Program $env:DTC_APP -Enabled True | Out-Null } else { Enable-NetFirewallRule -Name $env:DTC_RULE }; exit 0"#
        } else {
            r#"$ErrorActionPreference='Stop'; $rule=Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -eq $env:DTC_RULE }; if ($null -ne $rule) { $rule | Remove-NetFirewallRule -ErrorAction Stop }; exit 0"#
        };
        let output = powershell(script)
            .env("DTC_GROUP", super::PRODUCT_NAMESPACE)
            .env("DTC_RULE", rule_name)
            .env("DTC_APP", path)
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Firewall update failed for {}. Run with administrator rights. {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct Notifications {
    children: Vec<Child>,
}

impl Notifications {
    pub fn notify(&mut self, message: &str) {
        self.children
            .retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
        let script = r#"Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; $icon=New-Object System.Windows.Forms.NotifyIcon; $icon.Icon=[System.Drawing.SystemIcons]::Shield; $icon.Visible=$true; $icon.ShowBalloonTip(5000, 'DefendTClod', $env:DTC_MESSAGE, [System.Windows.Forms.ToolTipIcon]::Info); Start-Sleep -Seconds 6; $icon.Dispose()"#;
        if let Ok(child) = powershell(script).env("DTC_MESSAGE", message).spawn() {
            self.children.push(child);
        }
    }

    pub fn stop(&mut self) {
        for mut child in self.children.drain(..) {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

impl Drop for Notifications {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn reset_own_rules() -> Result<(), String> {
    wfp::reset_own_filters()?;
    let script = "$ErrorActionPreference='Stop'; Get-NetFirewallRule -ErrorAction Stop | Where-Object Group -eq $env:DTC_GROUP | Remove-NetFirewallRule -ErrorAction Stop; exit 0";
    let output = powershell(script)
        .env("DTC_GROUP", super::PRODUCT_NAMESPACE)
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}
