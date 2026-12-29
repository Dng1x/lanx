# Windows `uiAccess="true"` Setup for Elevated Fullscreen Games

> **Personal Workstation Only**: This optional workflow installs a machine-local self-signed code-signing certificate (`CN=LANX Local UIAccess`) so `lanx-tray.exe` runs with Windows' official `uiAccess="true"` (`asInvoker`) privilege. Use it only on personal single-user Windows machines. See [`SECURITY.md`](../SECURITY.md).

---

## 1. Why Elevated Fullscreen Games Block Normal Software KVM

When playing an Administrator-elevated (High Integrity Level) borderless fullscreen game on Windows 10/11:
1. **Local multi-monitor movement still works**: Windows `win32k` moves the cursor across local monitors natively if the game does not clip the cursor.
2. **Cross-device KVM stops responding**: A normal `Medium`-IL daemon using `RegisterRawInputDevices(..., RIDEV_INPUTSINK)` (`WM_INPUT`) and `WH_MOUSE_LL`/`WH_KEYBOARD_LL` hooks ([`crates/lanx-pal/src/windows.rs`](../crates/lanx-pal/src/windows.rs)) is silently blocked by **Windows UIPI** whenever a High-IL window holds foreground focus.
3. **Why running `lanx-tray.exe` as Administrator is the wrong fix**:
   - Under Windows UAC split-token isolation, `WinFsp.Disk` drive letters mounted via `FspFileSystemSetMountPoint` ([`crates/lanx-core/src/winfsp/fs.rs`](../crates/lanx-core/src/winfsp/fs.rs)) from an elevated Administrator token live in the elevated MS-DOS device namespace and **disappear from normal Windows Explorer**.
   - Elevating the entire daemon unnecessarily grants Administrator rights to child browser spawns and optional remote command execution.

---

## 2. Solution: Windows Official `uiAccess="true"` (`asInvoker`)

Embedding `<requestedExecutionLevel level="asInvoker" uiAccess="true"/>` ([`scripts/lanx-tray.uiaccess.manifest`](../scripts/lanx-tray.uiaccess.manifest)) and installing a locally Authenticode-signed copy into a trusted system path (`C:\Program Files\LANX\`) gives Windows' exact intended behavior:

- Runs at **`Medium+` integrity (`TokenUIAccess=1`, `Elevated=0`)** inside your normal user logon session.
- **UIPI exemption**: Receives `WM_INPUT`, `WH_MOUSE_LL`, `WH_KEYBOARD_LL`, `ClipCursor`, `SetCursorPos`, and places the `1×1` cursor-hider window in the elevated UIAccess topmost band over fullscreen games.
- **Zero WinFsp regression**: Mounted drives stay 100% visible in normal Windows Explorer, `lanx-tray.exe` stays unprivileged, and both `HKCU\...\Run\LanxTray` login autostart and Explorer shortcuts launch with **zero UAC prompts**.
- **Cross-IL single-instance deduplication**: [`bins/lanx/src/single_instance.rs`](../bins/lanx/src/single_instance.rs) maps `CreateMutexW` returning `NULL` + `ERROR_ACCESS_DENIED` to `SingleInstanceError::AlreadyRunning`, so launching a `Medium`-IL duplicate exits cleanly with code `0`.
- **Workspace build stays untouched**: `target\release\lanx-tray.exe` keeps no `uiAccess` manifest so `cargo test` and local dev binaries continue running directly outside `Program Files`.

---

## 3. Scripts & Security Design

| File | Purpose |
| :--- | :--- |
| [`scripts/lanx-tray.uiaccess.manifest`](../scripts/lanx-tray.uiaccess.manifest) | Embedded PE `RT_MANIFEST #1` (`level="asInvoker" uiAccess="true"`, `PerMonitorV2` DPI awareness, Windows 10/11 compatibility GUID) |
| [`scripts/windows-uiaccess-common.ps1`](../scripts/windows-uiaccess-common.ps1) | Shared PowerShell 5.1 helpers (Admin check, reparse-point-safe install path validation, running-tray guard, autostart & Desktop/Start Menu shortcut management) |
| [`scripts/install-windows-uiaccess.ps1`](../scripts/install-windows-uiaccess.ps1) | Idempotent Administrator installer/upgrader: creates or reuses an RSA-2048 SHA-256 `NonExportable` code-signing cert (`CN=LANX Local UIAccess`) with private key strictly in `Cert:\LocalMachine\My`, installs public-only DER cert into `LocalMachine\Root` and `LocalMachine\TrustedPublisher`, copies binaries + icon (plus optional `lanx-android-arm64` when built) into `C:\Program Files\LANX\` with atomic rollback, embeds manifest via Windows SDK `mt.exe` **before** signing `lanx-tray.exe` with `Set-AuthenticodeSignature`, verifies `Authenticode: Valid`, and updates autostart + shortcuts |
| [`scripts/check-windows-uiaccess.ps1`](../scripts/check-windows-uiaccess.ps1) | Read-only non-admin diagnostic verifying Authenticode status, embedded manifest, live `TokenUIAccess` / `Elevated`, `HKCU\...\Run\LanxTray`, and configured WinFsp drive visibility |
| [`scripts/uninstall-windows-uiaccess.ps1`](../scripts/uninstall-windows-uiaccess.ps1) | Reversible Administrator rollback: clears launchers (or restores workspace dev paths with `-RestoreDev`), removes only LANX files in `C:\Program Files\LANX\`, and removes `CN=LANX Local UIAccess` certs including private key deletion (`-DeleteKey`) |

---

## 4. Install, Upgrade, Check & Uninstall Runbook

### Install or Upgrade After Rebuilding Release Binaries
Requires the Windows 10/11 SDK (`mt.exe`) and a one-time elevated PowerShell:

```powershell
# 1. Exit any running lanx-tray via Tray Right-Click -> Exit
# 2. Build updated release binaries (normal PowerShell):
cargo build --release -p lanx --locked

# 3. Install / re-sign into C:\Program Files\LANX\ (elevated PowerShell):
.\scripts\install-windows-uiaccess.ps1

# 4. Launch from Desktop or Start Menu shortcut via Explorer (zero UAC prompt):
$desktop = [Environment]::GetFolderPath('Desktop')
Start-Process explorer.exe -ArgumentList "`"$desktop\LANX.lnk`""
```

### Non-Admin Verification
```powershell
.\scripts\check-windows-uiaccess.ps1
```
Expected healthy output:
- `Authenticode: Valid`
- `Manifest: level="asInvoker" uiAccess="true"`
- `TokenUIAccess=1 Elevated=0`
- Configured WinFsp drives `visible to caller: True`

### Complete Uninstall / Rollback
```powershell
# Exit lanx-tray via Tray Right-Click -> Exit, then run in elevated PowerShell:
.\scripts\uninstall-windows-uiaccess.ps1 -RestoreDev
```
