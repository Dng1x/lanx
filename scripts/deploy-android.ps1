<#
.SYNOPSIS
    Deploy and launch the native aarch64-linux-android `lanx` daemon on an Android device
    over Wireless ADB or USB ADB (uid 2000 shell, zero root, native /dev/uhid KVM).

.EXAMPLE
    .\scripts\deploy-android.ps1 -Serial 192.168.1.55:5555 -LowLatencyWifi

.EXAMPLE
    .\scripts\deploy-android.ps1 -Serial 192.168.1.55:5555 -ClusterKey "lanx_k1_..." -Background

.EXAMPLE
    .\scripts\deploy-android.ps1 -ShizukuOnly
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [string]$Binary = "",
    [string]$ClusterKey = "",
    [string]$LocalConfig = "",
    [string]$ConfigFile = "",
    [string]$DeviceName = "",
    [string]$ReceiveDir = "/sdcard/Download/Lanx",
    [string]$RemoteDir = "/data/local/tmp",
    [string[]]$StaticPeers = @(),
    [switch]$LowLatencyWifi,
    [switch]$Background,
    [switch]$ShizukuOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Info([string]$Msg) {
    Write-Host "[lanx-android] $Msg" -ForegroundColor Cyan
}

function Write-Warn([string]$Msg) {
    Write-Host "[lanx-android] WARN: $Msg" -ForegroundColor Yellow
}

function Fail([string]$Msg) {
    Write-Host "[lanx-android] ERROR: $Msg" -ForegroundColor Red
    exit 1
}

function Invoke-Adb {
    param(
        [string[]]$AdbArgs,
        [switch]$IgnoreExitCode
    )
    $fullArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Serial)) {
        $fullArgs += @("-s", $Serial)
    }
    $fullArgs += $AdbArgs
    $out = & adb @fullArgs 2>&1
    $code = $LASTEXITCODE
    if (-not $IgnoreExitCode -and $code -ne 0) {
        $text = ($out | Out-String).Trim()
        Fail "adb $($fullArgs -join ' ') failed (exit $code): $text"
    }
    return ($out | Out-String).Trim()
}

function Resolve-ClusterKeyFromToml([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return ""
    }
    $content = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
    if ([string]::IsNullOrWhiteSpace($content)) {
        return ""
    }
    $m = [regex]::Match($content, '(?m)^\s*cluster_key\s*=\s*"([^"]+)"')
    if ($m.Success) {
        return $m.Groups[1].Value.Trim()
    }
    return ""
}

function Escape-TomlString([string]$Val) {
    return $Val.Replace('\', '\\').Replace('"', '\"')
}

# 1. Verify `adb` is installed
if (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
    Fail "adb not found in PATH. Install Android Platform-Tools and ensure 'adb' is in PATH."
}

# 2. Resolve Android binary path
$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Binary)) {
    $candidates = @(
        (Join-Path $repoRoot "target\aarch64-linux-android\release\lanx"),
        (Join-Path $repoRoot "target\aarch64-linux-android\debug\lanx")
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) {
            $Binary = $c
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($Binary) -or -not (Test-Path -LiteralPath $Binary)) {
    Fail @"
Could not find compiled aarch64-linux-android 'lanx' binary.
Build it first from $repoRoot with either cargo-zigbuild or cargo-ndk:
  rustup target add aarch64-linux-android
  cargo zigbuild --release --target aarch64-linux-android -p lanx
  # or: cargo ndk -t arm64-v8a build --release -p lanx
Then re-run this script (or pass -Binary <path>).
"@
}

# Sanity check ELF header so a Windows PE binary is never pushed by mistake
$magic = [byte[]](Get-Content -LiteralPath $Binary -Encoding Byte -TotalCount 4)
if ($magic.Length -lt 4 -or $magic[0] -ne 0x7F -or $magic[1] -ne 0x45 -or $magic[2] -ne 0x4C -or $magic[3] -ne 0x46) {
    Fail "Binary '$Binary' is not an ELF executable (missing 0x7F 'E' 'L' 'F' header). Pass an aarch64-linux-android build."
}
Write-Info "Using Android binary: $Binary"

# 3. Connect wireless ADB if -Serial looks like host:port
if (-not [string]::IsNullOrWhiteSpace($Serial) -and $Serial -match '^[^:\s]+:\d+$') {
    $devicesOut = (& adb devices | Out-String)
    if ($devicesOut -notmatch [regex]::Escape($Serial) + "\s+device\b") {
        Write-Info "Connecting wireless ADB to $Serial ..."
        $conn = (& adb connect $Serial 2>&1 | Out-String).Trim()
        Write-Info $conn
    }
}

# Verify device connectivity
$state = Invoke-Adb -AdbArgs @("get-state") -IgnoreExitCode
if ($state -ne "device") {
    $devList = (& adb devices -l | Out-String).Trim()
    Fail "No ready ADB device (state='$state'). Connected devices:`n$devList`nTip: pass -Serial <ip:port> for Wireless ADB."
}

# 4. Inspect target Android device
$model = Invoke-Adb -AdbArgs @("shell", "getprop", "ro.product.model") -IgnoreExitCode
$release = Invoke-Adb -AdbArgs @("shell", "getprop", "ro.build.version.release") -IgnoreExitCode
$abi = Invoke-Adb -AdbArgs @("shell", "getprop", "ro.product.cpu.abi") -IgnoreExitCode
$shellId = Invoke-Adb -AdbArgs @("shell", "id") -IgnoreExitCode
$uhidLs = Invoke-Adb -AdbArgs @("shell", "ls -l /dev/uhid 2>&1") -IgnoreExitCode

Write-Info "Target device: $model (Android $release, ABI: $abi)"
Write-Info "Shell identity: $shellId"
Write-Info "/dev/uhid status: $uhidLs"
if ($abi -and $abi -notmatch 'arm64') {
    Write-Warn "Device ABI is '$abi' (expected arm64-v8a for aarch64-linux-android binary)."
}

# 5. Prepare lanx.toml (use -ConfigFile or generate matching cluster_key)
$remoteBin = "$RemoteDir/lanx"
$remoteCfg = "$RemoteDir/lanx.toml"
$tempCfg = ""

try {
    if ([string]::IsNullOrWhiteSpace($ConfigFile)) {
        if ([string]::IsNullOrWhiteSpace($ClusterKey)) {
            $searchPaths = @()
            if (-not [string]::IsNullOrWhiteSpace($LocalConfig)) {
                $searchPaths += $LocalConfig
            }
            $searchPaths += @(
                (Join-Path (Get-Location).Path "lanx.toml"),
                (Join-Path $repoRoot "lanx.toml"),
                (Join-Path $env:APPDATA "lanx\config.toml")
            )
            foreach ($p in $searchPaths) {
                $found = Resolve-ClusterKeyFromToml $p
                if (-not [string]::IsNullOrWhiteSpace($found) -and $found -ne "lanx_k1_CHANGE_ME_GENERATED_BY_LANX_INIT") {
                    $ClusterKey = $found
                    Write-Info "Loaded cluster_key from $p"
                    break
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($ClusterKey) -and -not [string]::IsNullOrWhiteSpace($env:LANX_CLUSTER_KEY)) {
            $ClusterKey = $env:LANX_CLUSTER_KEY.Trim()
            Write-Info "Loaded cluster_key from `$env:LANX_CLUSTER_KEY"
        }
        if ([string]::IsNullOrWhiteSpace($ClusterKey)) {
            Fail "No cluster_key found. Run 'lanx init' on your PC first, or pass -ClusterKey <key> / -LocalConfig <path> / -ConfigFile <path>."
        }

        if ([string]::IsNullOrWhiteSpace($DeviceName)) {
            if (-not [string]::IsNullOrWhiteSpace($model)) {
                $DeviceName = ($model.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
            }
            if ([string]::IsNullOrWhiteSpace($DeviceName)) {
                $DeviceName = "android-device"
            }
        }

        $peersToml = "[]"
        if ($StaticPeers.Count -gt 0) {
            $quoted = $StaticPeers | ForEach-Object { '"' + (Escape-TomlString $_) + '"' }
            $peersToml = "[" + ($quoted -join ", ") + "]"
        }

        $tomlContent = @"
# Auto-generated by scripts/deploy-android.ps1 for Android (uid 2000 Shizuku / Wireless ADB)

[node]
device_name = "$(Escape-TomlString $DeviceName)"
identity_file = "$RemoteDir/identity.key"

[security]
cluster_key = "$(Escape-TomlString $ClusterKey)"
agent_exec_enabled = false
local_api_require_token = false

[network]
listen_port = 52690
local_api_addr = "127.0.0.1:52691"
static_peers = $peersToml
allow_interfaces = []
deny_interfaces = []
allow_overlay_subnets = false

[transfer]
download_dir = "$(Escape-TomlString $ReceiveDir)"
conflict_policy = "rename"
chunk_size_bytes = 262144
max_concurrent_transfers = 4

[clipboard]
auto_sync = true
sync_images = true
max_bytes = 33554432

[kvm]
enabled = true
panic_hotkey = "Ctrl+Alt+Shift+Escape"
edge_dwell_ms = 35
corner_deadzone_px = 32
udp_fastpath = true
telemetry_redact_text_keys = true
"@

        $tempCfg = [System.IO.Path]::GetTempFileName()
        # Write UTF-8 without BOM so TOML parser on Android never sees a BOM prefix.
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($tempCfg, ($tomlContent -replace "`r`n", "`n"), $utf8NoBom)
        $ConfigFile = $tempCfg
    } else {
        if (-not (Test-Path -LiteralPath $ConfigFile)) {
            Fail "Specified -ConfigFile '$ConfigFile' does not exist."
        }
        Write-Info "Using custom Android config: $ConfigFile"
    }

    # 6. Push binary & config, set executable bit, create receive directory
    Write-Info "Pushing binary to $remoteBin ..."
    [void](Invoke-Adb -AdbArgs @("push", $Binary, $remoteBin))
    [void](Invoke-Adb -AdbArgs @("shell", "chmod 755 '$remoteBin'"))

    Write-Info "Pushing config to $remoteCfg ..."
    [void](Invoke-Adb -AdbArgs @("push", $ConfigFile, $remoteCfg))
    [void](Invoke-Adb -AdbArgs @("shell", "chmod 600 '$remoteCfg'"))

    Write-Info "Ensuring receive directory exists: $ReceiveDir"
    [void](Invoke-Adb -AdbArgs @("shell", "mkdir -p '$ReceiveDir'"))
}
finally {
    if (-not [string]::IsNullOrWhiteSpace($tempCfg) -and (Test-Path -LiteralPath $tempCfg)) {
        Remove-Item -LiteralPath $tempCfg -Force -ErrorAction SilentlyContinue
    }
}

# 7. Optional Wi-Fi low-latency mode (reduces KVM UDP jitter on Android Wi-Fi power-save)
if ($LowLatencyWifi) {
    Write-Info "Enabling Android Wi-Fi low-latency mode (best-effort)..."
    $wifiOut = Invoke-Adb -AdbArgs @("shell", "cmd wifi force-low-latency-mode enabled 2>&1") -IgnoreExitCode
    if (-not [string]::IsNullOrWhiteSpace($wifiOut)) {
        Write-Info "Wi-Fi low-latency response: $wifiOut"
    }
}

# 8. Print standalone Shizuku (`rish`) launch instructions
$shizukuCmd = "rish -c `"$remoteBin up --config $remoteCfg`""
Write-Host ""
Write-Host "=== Shizuku (rish) Standalone Launch Command ===" -ForegroundColor Green
Write-Host "  $shizukuCmd"
Write-Host "  (Background via Shizuku: rish -c `"nohup $remoteBin up --config $remoteCfg > $RemoteDir/lanx.log 2>&1 &`")"
Write-Host "================================================" -ForegroundColor Green
Write-Host ""

if ($ShizukuOnly) {
    Write-Info "Deployment complete (-ShizukuOnly set; skipped ADB daemon launch)."
    exit 0
}

# 9. Stop any previous instance and launch `lanx up`
[void](Invoke-Adb -AdbArgs @("shell", "pkill -f '$remoteBin up' >/dev/null 2>&1 || true") -IgnoreExitCode)

if ($Background) {
    Write-Info "Starting lanx daemon in background on Android (log: $RemoteDir/lanx.log)..."
    $bgCmd = "nohup '$remoteBin' up --config '$remoteCfg' > '$RemoteDir/lanx.log' 2>&1 < /dev/null &"
    [void](Invoke-Adb -AdbArgs @("shell", $bgCmd))
    Start-Sleep -Seconds 1
    $tail = Invoke-Adb -AdbArgs @("shell", "tail -n 20 '$RemoteDir/lanx.log' 2>&1") -IgnoreExitCode
    Write-Info "Daemon started. Recent log output:"
    Write-Host $tail
} else {
    Write-Info "Launching lanx daemon in foreground (press Ctrl+C to stop)..."
    $adbArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Serial)) {
        $adbArgs += @("-s", $Serial)
    }
    $adbArgs += @("shell", "'$remoteBin' up --config '$remoteCfg'")
    & adb @adbArgs
}
