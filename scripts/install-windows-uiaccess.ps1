<#
.SYNOPSIS
    Install or upgrade the release build from an elevated Windows PowerShell.
.DESCRIPTION
    Use a dedicated, administrator-writable directory under Program Files.
    HKCU and the shortcuts belong to the user running this script. Launch LANX
    afterwards from Explorer so it does not inherit an elevated console.
.PARAMETER AndroidBinary
    Optional Android ARM64 binary. Defaults to the workspace musl release build.
.EXAMPLE
    .\scripts\install-windows-uiaccess.ps1 -ConfigPath 'C:\Lanx\config.toml'
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\LANX",
    [string]$ConfigPath = "$env:APPDATA\lanx\config.toml",
    [string]$DesktopDir = [Environment]::GetFolderPath('DesktopDirectory'),
    [string]$StartMenuDir = [Environment]::GetFolderPath('Programs'),
    [string]$MtPath,
    [switch]$ForceStop,
    [switch]$SkipAutostart,
    [switch]$SkipShortcuts,
    [string]$AndroidBinary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\windows-uiaccess-common.ps1"
Assert-LanxAdministrator

function Find-LanxManifestTool {
    $bin = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    if (Test-Path -LiteralPath $bin) {
        $versions = Get-ChildItem -LiteralPath $bin -Directory |
            Where-Object { $_.Name -match '^\d+(\.\d+){1,3}$' } |
            Sort-Object { [version]$_.Name } -Descending
        foreach ($version in $versions) {
            $tool = Join-Path $version.FullName 'x64\mt.exe'
            if (Test-Path -LiteralPath $tool -PathType Leaf) { return $tool }
        }
    }
    throw 'Windows SDK x64 mt.exe not found. Install the Windows SDK or specify -MtPath.'
}

function Get-LanxSigningCertificate {
    $now = Get-Date
    # Require sha256WithRSAEncryption and an RSA-2048 public key on reuse.
    $cert = Get-ChildItem -Path Cert:\LocalMachine\My -CodeSigningCert | Where-Object {
        $_.Subject -eq $LanxSubject -and $_.Issuer -eq $LanxSubject -and $_.HasPrivateKey -and
        $_.NotBefore -le $now -and $_.NotAfter -gt $now -and
        $_.SignatureAlgorithm.Value -eq '1.2.840.113549.1.1.11' -and
        $_.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1' -and
        $_.PublicKey.Key.KeySize -eq 2048
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        $options = @{
            Subject = $LanxSubject
            Type = 'CodeSigningCert'
            CertStoreLocation = 'Cert:\LocalMachine\My'
            KeyAlgorithm = 'RSA'
            KeyLength = 2048
            HashAlgorithm = 'SHA256'
            KeyExportPolicy = 'NonExportable'
            NotAfter = $now.AddYears(3)
        }
        $cert = New-SelfSignedCertificate @options
    }

    # RawData is DER public certificate data, without the My store's key reference.
    $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)
    foreach ($name in 'Root', 'TrustedPublisher') {
        $path = "Cert:\LocalMachine\$name\$($cert.Thumbprint)"
        if (Test-Path -LiteralPath $path) {
            if (-not (Get-Item -LiteralPath $path).HasPrivateKey) { continue }
            Remove-Item -Path $path
        }
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'LocalMachine')
        try {
            $store.Open('ReadWrite')
            $store.Add($public)
        } finally {
            $store.Close()
        }
        if ((Get-Item -LiteralPath $path).HasPrivateKey) {
            throw "Unexpected private key reference in $name."
        }
    }
    return $cert
}

$InstallDir = Resolve-LanxInstallDir $InstallDir
$tray = Join-Path $InstallDir 'lanx-tray.exe'
$manifest = Join-Path $PSScriptRoot 'lanx-tray.uiaccess.manifest'
$files = [ordered]@{
    'lanx-tray.exe' = Join-Path $LanxRelease 'lanx-tray.exe'
    'lanx.exe' = Join-Path $LanxRelease 'lanx.exe'
    'lanx.ico' = $LanxIcon
}
if (-not $PSBoundParameters.ContainsKey('AndroidBinary')) {
    $AndroidBinary = Join-Path $LanxRoot 'target\aarch64-unknown-linux-musl\release\lanx'
}
if ($AndroidBinary -and (Test-Path -LiteralPath $AndroidBinary -PathType Leaf)) {
    $files['lanx-android-arm64'] = (Get-Item -LiteralPath $AndroidBinary).FullName
}
if (-not $MtPath) { $MtPath = Find-LanxManifestTool }
foreach ($source in @($MtPath, $manifest) + @($files.Values)) {
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing input file: $source" }
}
$MtPath = (Get-Item -LiteralPath $MtPath).FullName
Assert-LanxTrayStopped $tray -ForceStop:$ForceStop
[IO.Directory]::CreateDirectory($InstallDir) | Out-Null

# Move old files aside so embedding and signing always operate on fresh copies.
$suffix = '.bak-' + [guid]::NewGuid().ToString('N')
$updated = @()
try {
    foreach ($name in $files.Keys) {
        $dest = Join-Path $InstallDir $name
        if (Test-Path -LiteralPath $dest) { [IO.File]::Move($dest, $dest + $suffix) }
        $updated += $dest
        [IO.File]::Copy($files[$name], $dest)
    }

    & $MtPath -nologo -manifest $manifest "-outputresource:$tray;#1"
    if ($LASTEXITCODE -ne 0) { throw "mt.exe failed with exit code $LASTEXITCODE." }

    $cert = Get-LanxSigningCertificate
    Set-AuthenticodeSignature -LiteralPath $tray -Certificate $cert -HashAlgorithm SHA256 | Out-Null
    $signature = Get-AuthenticodeSignature -LiteralPath $tray
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
        throw "LANX signature verification failed ($($signature.Status)): $($signature.StatusMessage)"
    }
} catch {
    foreach ($dest in $updated) {
        [IO.File]::Delete($dest)
        if (Test-Path -LiteralPath ($dest + $suffix)) { [IO.File]::Move($dest + $suffix, $dest) }
    }
    throw
}
foreach ($dest in $updated) { [IO.File]::Delete($dest + $suffix) }

$launchers = @{
    TrayPath = $tray
    IconPath = Join-Path $InstallDir 'lanx.ico'
    ConfigPath = $ConfigPath
    DesktopDir = $DesktopDir
    StartMenuDir = $StartMenuDir
    SkipAutostart = $SkipAutostart
    SkipShortcuts = $SkipShortcuts
}
Set-LanxLaunchers @launchers
Write-Output "Installed $tray (Valid, signer $($cert.Thumbprint)). Start LANX from Explorer."
