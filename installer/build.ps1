$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$packageVersion = [regex]::Match(
    (Get-Content -Raw (Join-Path $root 'Cargo.toml')),
    '(?m)^version\s*=\s*"((\d+\.\d+\.\d+)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)"'
)
if (!$packageVersion.Success) { throw 'Cargo package version not found.' }
$version = $packageVersion.Groups[1].Value
$windowsVersion = $packageVersion.Groups[2].Value + '.0'

Push-Location $root
try {
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    $cargoPath = if ($cargo) { $cargo.Source } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
    & $cargoPath build --release --locked
    if ($LASTEXITCODE -ne 0) { throw 'The release build failed.' }

    $stage = Join-Path $root 'target\installer'
    [void](New-Item -ItemType Directory -Path $stage -Force)
    $output = Join-Path $stage "DefendTClod-$version-x64-Setup.exe"
    $assemblyInfo = Join-Path $stage 'AssemblyInfo.cs'
    @"
using System.Reflection;
[assembly: AssemblyTitle("DefendTClod Setup")]
[assembly: AssemblyProduct("DefendTClod")]
[assembly: AssemblyVersion("$windowsVersion")]
[assembly: AssemblyFileVersion("$windowsVersion")]
[assembly: AssemblyInformationalVersion("$version")]
"@ | Set-Content -LiteralPath $assemblyInfo -Encoding ASCII
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $bootstrap = Join-Path $PSScriptRoot 'Bootstrap.cs'
    $setup = Join-Path $PSScriptRoot 'setup.ps1'
    $manifest = Join-Path $PSScriptRoot 'setup.manifest'
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /reference:System.Windows.Forms.dll `
        "/out:$output" /win32icon:assets/defendtclod.ico "/win32manifest:$manifest" `
        '/resource:target/release/defendtclod.exe,DefendTClod.exe' "/resource:$setup,setup.ps1" '/resource:LICENSE,LICENSE' `
        $bootstrap $assemblyInfo
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $output -PathType Leaf)) {
        throw 'The Windows installer could not be compiled.'
    }
    Get-Item -LiteralPath $output
} finally {
    Pop-Location
}
