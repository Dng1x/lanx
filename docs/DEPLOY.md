# Cross-Platform Build & Deployment Guide

This guide covers building and deploying `LANX` across **Windows**, **macOS**, and **zero-APK Android** on a trusted private LAN.

> **Security Reminder**: Run `LANX` only on trusted private LANs or private overlays (Tailscale/WireGuard). Never expose ports `52690` or `52691` to the public Internet. See [`SECURITY.md`](../SECURITY.md).

---

## 1. Windows (x86_64)

### Build
```powershell
cargo test --workspace --locked
cargo build --release -p lanx --locked
```

Produces two binaries under `target\release\`:
- `lanx.exe` — console CLI, foreground daemon (`lanx up`), autostart CLI, and MCP stdio proxy (`lanx mcp`).
- `lanx-tray.exe` — windowless GUI daemon (`windows_subsystem = "windows"`) with monochrome focus system tray icon, dynamic quick-control menu, single-instance mutex, and 5 MiB rotating file logging (`%APPDATA%\lanx\logs\lanx.log`).

### First-Time Setup & Login Auto-Start
```powershell
# 1. Generate %APPDATA%\lanx\config.toml with a unique 256-bit cluster_key
.\target\release\lanx.exe init

# 2. Optional: register windowless login autostart (HKCU\...\Run\LanxTray, zero UAC)
.\target\release\lanx.exe autostart enable
.\target\release\lanx.exe autostart status
```

To use the embedded Web Console, start `lanx-tray.exe` (or `lanx.exe up`) and open `http://127.0.0.1:52691/`.

> **Elevated Fullscreen Games**: If you play Administrator-elevated fullscreen games and want seamless KVM cursor crossing without losing WinFsp Explorer drive visibility, see [`docs/WINDOWS_UIACCESS.md`](WINDOWS_UIACCESS.md).

### Rebuilding on Windows
Before running `cargo build --release -p lanx`, exit any running `lanx-tray.exe` via **Tray Right-Click → Exit** so file locks on `lanx-tray.exe` / `lanx.exe` are released and WinFsp drives unmount cleanly.

---

## 2. macOS (Apple Silicon & Intel)

### Build
```bash
cargo test --workspace --locked
cargo build --release -p lanx --locked
```

> **macOS Audio Capture Requirement**: `crates/lanx-pal/src/macos_audio_tap.m` compiles automatically via `/usr/bin/clang -fobjc-arc` on macOS. CoreAudio Process Tap system audio capture requires **macOS 14.2 or later** (no BlackHole or virtual audio drivers needed).

### Safe Binary Installation on Apple Silicon
Never overwrite a running Apple Silicon binary in place with `cp -f` (macOS code-signature validation may send `SIGKILL`). Always stage and atomically replace:

```bash
mkdir -p ~/.local/bin
cp target/release/lanx ~/.local/bin/lanx.new
mv -f ~/.local/bin/lanx.new ~/.local/bin/lanx
```

### Initialize & Permissions
```bash
~/.local/bin/lanx init   # or paste the same security.cluster_key into ~/.config/lanx/config.toml
~/.local/bin/lanx up
```

Grant permissions in **System Settings → Privacy & Security**:
- **Accessibility**: required for KVM input capture & injection (`CGEventTap` / `CGEventPost`).
- **Screen & System Audio Recording** (System Audio Recording Only): required for multi-device audio capture (macOS 14.2+) and screenshots.

---

## 3. Android (Zero-APK, Zero-Root, Static `aarch64-unknown-linux-musl`)

`LANX` runs on Android as a standalone static ARM64 musl binary under `uid=2000 (shell)` via **Wireless ADB** or **Shizuku** — no APK installation, no root, and no Android NDK required.

### Cross-Compile from Windows using Zig (`aarch64-unknown-linux-musl`)
1. Install the Rust target:
   ```powershell
   rustup target add aarch64-unknown-linux-musl
   ```
2. Ensure Python 3 (`python` or `py -3`, or set `LANX_PYTHON`) and `zig` (in `PATH`, `LANX_ZIG_EXE`, or WinGet) are available.
3. Build using the included Zig linker wrapper ([`scripts/zig-aarch64-musl.cmd`](../scripts/zig-aarch64-musl.cmd) + [`scripts/zig_linker.py`](../scripts/zig_linker.py), which strips flags unsupported by newer Zig versions):
   ```powershell
   $env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = "$PWD\scripts\zig-aarch64-musl.cmd"
   $env:RUSTFLAGS = "-C target-feature=+crt-static -C link-self-contained=no"
   cargo build --release --target aarch64-unknown-linux-musl --features android-pal -p lanx --locked
   ```

### Deploy via Wireless ADB (or Built-in Web Console ADB Assistant)
You can deploy either from the **Windows Web Console** (which discovers `_adb-tls-pairing._tcp` / `_adb-tls-connect._tcp` via mDNS, pairs, pushes the binary, writes `/data/local/tmp/lanx.toml`, and wakes the daemon) or via [`scripts/deploy-android.ps1`](../scripts/deploy-android.ps1) / [`scripts/deploy-android.sh`](../scripts/deploy-android.sh):

```powershell
# Use modern Android Platform-Tools adb (>= 33) for Wireless Debugging
.\scripts\deploy-android.ps1 -Serial 192.0.2.30:5555 -Background
```

Manual deployment reference:
```powershell
adb connect 192.0.2.30:<PORT>
adb -s 192.0.2.30:<PORT> push .\target\aarch64-unknown-linux-musl\release\lanx /data/local/tmp/lanx.new
adb -s 192.0.2.30:<PORT> shell 'killall lanx 2>/dev/null || true; sleep 1.2; mv -f /data/local/tmp/lanx.new /data/local/tmp/lanx; chmod 755 /data/local/tmp/lanx; setsid nohup /data/local/tmp/lanx --config /data/local/tmp/lanx.toml up >/data/local/tmp/lanx.log 2>&1 </dev/null & sleep 2; ps -ef | grep "[l]anx"'
```

### Operational Notes on Android Wireless Debugging
- Android 11+ Wireless Debugging uses a randomized TLS port whenever toggled and may turn off automatically on network change or OEM power saving.
- `LANX` does **not** need Wireless Debugging to stay on after startup — once `/data/local/tmp/lanx` is running, you can disable Wireless Debugging and the daemon will automatically stay connected (and reconnect across IP changes) over encrypted LAN discovery until the device reboots.
- Always stop an older Android process with `killall lanx` (never `pkill -f "...lanx..."`, which kills its own `sh -c` wrapper) and wait `>= 1.2s` before restarting so ports `52690`/`52691` release cleanly.

---

## 4. Minimal Multi-Device Topology Config Example

On your Windows primary host (`%APPDATA%\lanx\config.toml`):
```toml
[node]
device_name = "workstation"

[security]
cluster_key = "lanx_k1_<generated-by-lanx-init>"
agent_exec_enabled = false

[kvm.topology.neighbors]
left = "laptop-mac"
bottom = "tablet-android"

[vfs]
enabled = true
soft_delete = true

[[vfs.mounts]]
device = "laptop-mac"
drive = "G:"
label = "Mac"
enabled = true

[[vfs.mounts]]
device = "tablet-android"
drive = "H:"
label = "Tablet"
enabled = true
```

On the left neighbor (`laptop-mac`), set the reciprocal edge (`[kvm.topology.neighbors] right = "workstation"`), or configure and sync reciprocal edges directly from the **Web Console → Topology** view.
