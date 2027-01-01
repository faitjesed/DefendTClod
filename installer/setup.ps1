param([switch]$Uninstall, [string]$Version)

$ErrorActionPreference = 'Stop'
$powerShell = Join-Path $PSHOME 'powershell.exe'
$shell = New-Object -ComObject WScript.Shell

try {
    if (![Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
        $arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $PSCommandPath
        if ($Uninstall) { $arguments += ' -Uninstall' }
        if ($Version) { $arguments += ' -Version "{0}"' -f $Version }
        $native = Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
        $child = Start-Process -FilePath $native -ArgumentList $arguments -Wait -PassThru
        exit $child.ExitCode
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $PSCommandPath
        if ($Uninstall) { $arguments += ' -Uninstall' }
        if ($Version) { $arguments += ' -Version "{0}"' -f $Version }
        $child = Start-Process -FilePath $powerShell -ArgumentList $arguments -Verb RunAs -Wait -PassThru
        exit $child.ExitCode
    }

    $installDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DefendTClod'
    $app = Join-Path $installDir 'DefendTClod.exe'
    $uninstaller = Join-Path $installDir 'setup.ps1'
    $license = Join-Path $installDir 'LICENSE'
    $shortcutPath = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'DefendTClod.lnk'
    $registry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DefendTClod'

    if (Get-Process -Name 'DefendTClod' -ErrorAction SilentlyContinue) {
        throw 'Exit DefendTClod from the system tray and run this again.'
    }

    if ($Uninstall) {
        if (!(Test-Path -LiteralPath $app -PathType Leaf)) {
            throw 'DefendTClod.exe is missing. Reinstall DefendTClod before removing it.'
        }
        $cleanup = Start-Process -FilePath $app -ArgumentList '--uninstall-service' -Wait -PassThru
        if ($cleanup.ExitCode -ne 0) { exit $cleanup.ExitCode }

        foreach ($file in @('DefendTClod.Service.exe', 'DefendTClod.exe', 'LICENSE', 'setup.ps1')) {
            $path = Join-Path $installDir $file
            if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
        }
        if (!(Get-ChildItem -LiteralPath $installDir -Force)) { Remove-Item -LiteralPath $installDir }
        if (Test-Path -LiteralPath $shortcutPath) { Remove-Item -LiteralPath $shortcutPath }
        if (Test-Path -LiteralPath $registry) { Remove-Item -LiteralPath $registry }
        [void]$shell.Popup('DefendTClod and its Windows service have been removed.', 0, 'DefendTClod', 64)
        exit 0
    }

    if ($Version -notmatch '^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
        throw 'Missing or invalid package version.'
    }
    $source = Join-Path $PSScriptRoot 'DefendTClod.exe'
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'The installer payload is missing.' }
    [void](New-Item -ItemType Directory -Path $installDir -Force)
    if ((Get-Item -LiteralPath $installDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The installation directory is a reparse point.'
    }
    foreach ($file in @($app, $uninstaller, $license)) {
        if ((Test-Path -LiteralPath $file) -and
            ((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'An installation file is a reparse point.'
        }
    }
    Copy-Item -LiteralPath $source -Destination $app -Force
    Copy-Item -LiteralPath $PSCommandPath -Destination $uninstaller -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination $license -Force

    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $app
    $shortcut.WorkingDirectory = $installDir
    $shortcut.IconLocation = "$app,0"
    $shortcut.Save()

    [void](New-Item -Path $registry -Force)
    $properties = @{
        DisplayName = 'DefendTClod'
        DisplayVersion = $Version
        DisplayIcon = $app
        InstallLocation = $installDir
        UninstallString = '"{0}" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{1}" -Uninstall' -f $powerShell, $uninstaller
    }
    foreach ($entry in $properties.GetEnumerator()) {
        [void](New-ItemProperty -Path $registry -Name $entry.Key -Value $entry.Value -PropertyType String -Force)
    }
    foreach ($name in @('NoModify', 'NoRepair')) {
        [void](New-ItemProperty -Path $registry -Name $name -Value 1 -PropertyType DWord -Force)
    }
    [void]$shell.Popup('DefendTClod is installed. Open it from the Start menu.', 0, 'DefendTClod', 64)
} catch {
    [void]$shell.Popup($_.Exception.Message, 0, 'DefendTClod', 16)
    exit 1
}
