<#
.SYNOPSIS
    Inspect LANX from a normal, non-elevated Windows PowerShell. Nothing is launched or changed.
.DESCRIPTION
    Drive letters default to the [[vfs.mounts]] entries in the LANX config
    (from -ConfigPath, LanxTray, or APPDATA). If no mounts are found, the drive
    check is skipped. Use -DriveLetters to specify drives explicitly.
    Visibility does not prove drive ownership.
.EXAMPLE
    .\scripts\check-windows-uiaccess.ps1 -DriveLetters X:,Y:
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\LANX",
    [string]$ConfigPath,
    [ValidatePattern('^[A-Za-z]:?\\?$')]
    [string[]]$DriveLetters
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\windows-uiaccess-common.ps1"

if (-not ('Lanx.UIAccessCheck' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Lanx {
    public static class UIAccessCheck {
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        static extern IntPtr LoadLibraryEx(string file, IntPtr reserved, uint flags);
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        static extern IntPtr FindResource(IntPtr module, IntPtr name, IntPtr type);
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern uint SizeofResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32.dll")]
        static extern IntPtr LockResource(IntPtr resource);
        [DllImport("kernel32.dll")]
        static extern bool FreeLibrary(IntPtr module);

        public static byte[] Manifest(string path) {
            // LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
            IntPtr module = LoadLibraryEx(path, IntPtr.Zero, 0x60);
            if (module == IntPtr.Zero) throw new Win32Exception();
            try {
                IntPtr entry = FindResource(module, (IntPtr)1, (IntPtr)24); // RT_MANIFEST #1
                if (entry == IntPtr.Zero) return null;
                uint size = SizeofResource(module, entry);
                if (size == 0 || size > 1024 * 1024) throw new InvalidOperationException("Invalid manifest size.");
                IntPtr resource = LoadResource(module, entry);
                if (resource == IntPtr.Zero) throw new Win32Exception();
                IntPtr data = LockResource(resource);
                if (data == IntPtr.Zero) throw new InvalidOperationException("Cannot read manifest.");
                byte[] bytes = new byte[size];
                Marshal.Copy(data, bytes, 0, bytes.Length);
                return bytes;
            } finally {
                FreeLibrary(module);
            }
        }

        [DllImport("kernel32.dll", SetLastError=true)]
        static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder path, ref int size);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out int value, int size, out int used);

        static string TokenValue(SafeAccessTokenHandle token, int kind) {
            int value, used;
            if (!GetTokenInformation(token, kind, out value, sizeof(int), out used))
                return "unavailable (" + new Win32Exception().Message + ")";
            return value.ToString();
        }

        public static string ProcessStatus(int pid) {
            using (var process = OpenProcess(0x1000, false, pid)) { // PROCESS_QUERY_LIMITED_INFORMATION
                if (process.IsInvalid) throw new Win32Exception();
                int size = 32768;
                var path = new StringBuilder(size);
                string image = "unavailable";
                if (QueryFullProcessImageName(process, 0, path, ref size)) image = path.ToString();
                SafeAccessTokenHandle token;
                if (!OpenProcessToken(process, 0x0008, out token)) // TOKEN_QUERY
                    return image + " TokenUIAccess=unavailable (" + new Win32Exception().Message + ")";
                using (token) {
                    return image + " TokenUIAccess=" + TokenValue(token, 26) + " Elevated=" + TokenValue(token, 20);
                }
            }
        }
    }
}
'@
}

function Get-LanxManifestStatus([string]$Path) {
    $bytes = [Lanx.UIAccessCheck]::Manifest($Path)
    if ($null -eq $bytes) { return 'missing RT_MANIFEST #1' }
    $stream = [IO.MemoryStream]::new($bytes)
    $reader = [Xml.XmlReader]::Create($stream)
    try {
        $doc = [xml]::new()
        $doc.XmlResolver = $null
        $doc.Load($reader)
        $ns = [Xml.XmlNamespaceManager]::new($doc.NameTable)
        $ns.AddNamespace('v3', 'urn:schemas-microsoft-com:asm.v3')
        # The enclosing trustInfo can use asm.v2 or asm.v3.
        $level = $doc.SelectSingleNode('//v3:requestedPrivileges/v3:requestedExecutionLevel', $ns)
        if (-not $level) { return 'missing requestedExecutionLevel' }
        return 'level="{0}" uiAccess="{1}"' -f $level.GetAttribute('level'), $level.GetAttribute('uiAccess')
    } finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Get-LanxMountLetters([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $mount = $false
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        if ($line -match '^\s*\[') {
            $mount = $line -match '^\s*\[\[\s*vfs\.mounts\s*\]\]'
        } elseif ($mount -and $line -match '^\s*drive\s*=\s*["'']([A-Za-z]):\\{0,2}["'']') {
            $Matches[1]
        }
    }
}

$tray = Join-Path $InstallDir 'lanx-tray.exe'
if (Test-Path -LiteralPath $tray -PathType Leaf) {
    $tray = (Get-Item -LiteralPath $tray).FullName
    Write-Output "Installed tray: $tray"
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $tray
        Write-Output "Authenticode: $($signature.Status)"
    } catch { Write-Warning "Authenticode unavailable: $_" }
    try {
        Write-Output "Manifest: $(Get-LanxManifestStatus $tray)"
    } catch { Write-Warning "Manifest unavailable: $_" }
} else {
    Write-Output "Not installed: $tray"
}

$processes = @(Get-Process -Name lanx-tray -ErrorAction SilentlyContinue)
if (-not $processes) { Write-Output 'lanx-tray: not running' }
foreach ($process in $processes) {
    try {
        $status = [Lanx.UIAccessCheck]::ProcessStatus($process.Id)
    } catch {
        $reason = $_.Exception.GetBaseException().Message
        $status = "path and TokenUIAccess unavailable (limited access or process exited): $reason"
    }
    Write-Output "lanx-tray PID $($process.Id): $status"
}

$command = Get-LanxAutostart
if ($command) { Write-Output "HKCU Run\LanxTray: $command" }
else { Write-Output 'HKCU Run\LanxTray: not set' }

if (-not $DriveLetters) {
    if (-not $ConfigPath) {
        if ($command -match '--config\s+"([^"]+)"') { $ConfigPath = $Matches[1] }
        else { $ConfigPath = "$env:APPDATA\lanx\config.toml" }
    }
    try { $DriveLetters = @(Get-LanxMountLetters $ConfigPath) }
    catch { Write-Warning "Could not read mount letters: $_" }
    if (-not $DriveLetters) {
        Write-Output 'No configured VFS mounts were found. Pass -DriveLetters explicitly to check drive visibility.'
        return
    }
}
$visible = [Environment]::GetLogicalDrives()
foreach ($letter in $DriveLetters) {
    $drive = $letter.Substring(0, 1).ToUpperInvariant() + ':'
    $isVisible = $visible -contains "$drive\"
    Write-Output "Drive $drive visible to caller: $isVisible"
}
