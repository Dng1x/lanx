# Shared by the Windows UIAccess scripts. Sourcing this file makes no system changes.
$LanxRunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$LanxSubject = 'CN=LANX Local UIAccess'
$LanxRoot = Split-Path -Parent $PSScriptRoot
$LanxRelease = Join-Path $LanxRoot 'target\release'
$LanxIcon = Join-Path $LanxRoot 'crates\lanx-ui\assets\favicon.ico'

function Assert-LanxAdministrator {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script in Windows PowerShell as Administrator for the intended LANX user.'
    }
}

function Resolve-LanxInstallDir([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'InstallDir cannot be empty.' }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $dir = [IO.DirectoryInfo]::new($full)
    if (-not $dir.Parent -or $dir.FullName.TrimEnd('\') -eq $LanxRelease) {
        throw "Unsafe LANX installation directory: $full"
    }
    for ($parent = $dir; $parent; $parent = $parent.Parent) {
        if ($parent.Exists -and ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing to follow a directory link: $($parent.FullName)"
        }
    }
    return $dir.FullName.TrimEnd('\')
}

function Assert-LanxTrayStopped([string]$TrayPath, [switch]$ForceStop) {
    foreach ($process in [Diagnostics.Process]::GetProcessesByName('lanx-tray')) {
        if ($process.HasExited) { continue }
        $path = $process.MainModule.FileName
        if (-not $path) { throw "Cannot determine the path of lanx-tray PID $($process.Id)." }
        if ($path -ne $TrayPath) { continue }
        if (-not $ForceStop) {
            throw "LANX is running (PID $($process.Id)). Exit via the tray first or pass -ForceStop."
        }
        Stop-Process -InputObject $process -Force
        if (-not $process.WaitForExit(10000)) {
            throw "Timed out waiting for $TrayPath to exit."
        }
    }
}

function Get-LanxAutostart {
    if (Test-Path -LiteralPath $LanxRunKey) {
        return (Get-Item -LiteralPath $LanxRunKey).GetValue('LanxTray', $null, 'DoNotExpandEnvironmentNames')
    }
}

function Set-LanxLaunchers {
    param(
        [string]$TrayPath, [string]$IconPath, [string]$ConfigPath,
        [string]$DesktopDir, [string]$StartMenuDir,
        [switch]$SkipAutostart, [switch]$SkipShortcuts, [switch]$Clear
    )
    if ($SkipAutostart -and $SkipShortcuts) { return }
    if (-not $Clear) {
        $config = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigPath)
        $arguments = '--config "{0}"' -f $config
        $command = '"{0}" {1}' -f $TrayPath, $arguments
    }

    if (-not $SkipAutostart) {
        if ($Clear) {
            $current = Get-LanxAutostart
            if ($current -and $current.StartsWith(('"{0}"' -f $TrayPath), [StringComparison]::OrdinalIgnoreCase)) {
                Remove-ItemProperty -LiteralPath $LanxRunKey -Name LanxTray
            }
        } else {
            if (-not (Test-Path -LiteralPath $LanxRunKey)) {
                New-Item -Path $LanxRunKey | Out-Null
            }
            New-ItemProperty -LiteralPath $LanxRunKey -Name LanxTray -PropertyType String -Value $command -Force | Out-Null
        }
    }
    if ($SkipShortcuts) { return }

    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in @($DesktopDir, $StartMenuDir)) {
        $dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($folder)
        $link = Join-Path $dir 'LANX.lnk'
        if ($Clear) {
            if ((Test-Path -LiteralPath $link) -and $shell.CreateShortcut($link).TargetPath -eq $TrayPath) {
                Remove-Item -LiteralPath $link
            }
        } else {
            [IO.Directory]::CreateDirectory($dir) | Out-Null
            $shortcut = $shell.CreateShortcut($link)
            $shortcut.TargetPath = $TrayPath
            $shortcut.Arguments = $arguments
            $shortcut.WorkingDirectory = Split-Path -Parent $TrayPath
            $shortcut.IconLocation = "$IconPath,0"
            $shortcut.Save()
        }
    }
}
