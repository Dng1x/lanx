<#
.SYNOPSIS
    Remove the UIAccess installation and its machine-wide LANX certificates as Administrator.
.DESCRIPTION
    By default, clear only launchers pointing to this installation. Use -RestoreDev
    to point them to the workspace release build. User data is left in place.
.EXAMPLE
    .\scripts\uninstall-windows-uiaccess.ps1 -RestoreDev
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\LANX",
    [string]$ConfigPath = "$env:APPDATA\lanx\config.toml",
    [string]$DesktopDir = [Environment]::GetFolderPath('DesktopDirectory'),
    [string]$StartMenuDir = [Environment]::GetFolderPath('Programs'),
    [switch]$ForceStop,
    [switch]$RestoreDev,
    [switch]$SkipAutostart,
    [switch]$SkipShortcuts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\windows-uiaccess-common.ps1"
Assert-LanxAdministrator

$InstallDir = Resolve-LanxInstallDir $InstallDir
$tray = Join-Path $InstallDir 'lanx-tray.exe'
$launchers = @{
    TrayPath = $tray
    ConfigPath = $ConfigPath
    DesktopDir = $DesktopDir
    StartMenuDir = $StartMenuDir
    SkipAutostart = $SkipAutostart
    SkipShortcuts = $SkipShortcuts
    Clear = -not $RestoreDev
}
if ($RestoreDev) {
    $launchers.TrayPath = Join-Path $LanxRelease 'lanx-tray.exe'
    $launchers.IconPath = $LanxIcon
    if (-not (Test-Path -LiteralPath $launchers.TrayPath -PathType Leaf)) {
        throw "Cannot restore development launchers. Missing $($launchers.TrayPath)."
    }
}
Assert-LanxTrayStopped $tray -ForceStop:$ForceStop
Set-LanxLaunchers @launchers

# Never recursively delete a caller-supplied directory.
if (Test-Path -LiteralPath $InstallDir -PathType Container) {
    foreach ($name in 'lanx-tray.exe', 'lanx.exe', 'lanx.ico', 'lanx-android-arm64') {
        [IO.File]::Delete((Join-Path $InstallDir $name))
    }
    if (Get-ChildItem -LiteralPath $InstallDir -Force) {
        Write-Warning "Preserved unrelated files in $InstallDir."
    } else {
        [IO.Directory]::Delete($InstallDir)
    }
}

foreach ($name in 'TrustedPublisher', 'Root', 'My') {
    $certs = Get-ChildItem -Path "Cert:\LocalMachine\$name" |
        Where-Object { $_.Subject -eq $LanxSubject }
    foreach ($cert in $certs) {
        $path = "Cert:\LocalMachine\$name\$($cert.Thumbprint)"
        if ($name -eq 'My' -and $cert.HasPrivateKey) {
            Remove-Item -Path $path -DeleteKey
        } else {
            Remove-Item -Path $path
        }
    }
}
Write-Output "Removed LANX UIAccess from $InstallDir."
