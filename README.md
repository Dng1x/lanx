# LANX

**An Agent-Hackable, Agent-Usable Pure-Rust LAN Device Mesh**  
*Windows · macOS · Zero-APK Android*

[简体中文](README.zh-CN.md) · [Agent Playbook (`AGENTS.md`)](AGENTS.md) · [Architecture](docs/ARCHITECTURE.md) · [Protocol](docs/PROTOCOL.md) · [Security Model](SECURITY.md)

---

## Philosophy: Coding with Agent × Using with Agent

Most cross-device KVM / file / audio suites try to be shrink-wrapped consumer software for every OS version, OEM Android ROM, and monitor combination. They grow into heavy Electron or multi-language monoliths that are painful to modify when your own desk hits an edge case.

**`LANX` takes the opposite approach — malleable personal software built for the Agent era:**

1. **Coding with Agent (Built to be forked, adapted & deployed by your Coding Agent)**
   - **100% pure-Rust build graph**: zero C/CMake/OpenSSL/`ring`/`aws-lc-rs`, zero Electron/Tauri/Flutter, zero Android Studio/JDK required to build.
   - **Zero-build embedded Web UI**: plain HTML + CSS + Vanilla ES2022 embedded via `rust-embed`.
   - **Strict 8-crate boundaries + trait mocks**: OS quirks live cleanly inside `crates/lanx-pal/`, tested offline with `cargo test --workspace --locked`.
   - **First-class [`AGENTS.md`](AGENTS.md)**: gives Claude Code, Codex, Antigravity, or Cursor the exact crate map, hard OS invariants, and safe verification commands so it can adapt `LANX` to your own hardware in minutes.
2. **Using with Agent (Turns your desk into one workspace for both you and your AI Agent)**
   - Exposes remote macOS and Android directories as **on-demand Windows native drives (`WinFsp`)** without duplicating storage via folder sync.
   - Synthesizes a virtual **`/.lanx/` perception layer** (`status.json`, `recent.json`, `tree.txt`, `clipboard.txt`, `outbox/`) on every peer.
   - Serves a local **`127.0.0.1:52691` MCP (HTTP + stdio) / REST / WebSocket Gateway** with **18 built-in MCP tools** so your local AI Agent can inspect, transfer, and automate across every device on your LAN.

### Explicit Non-Goals
- **Not a generalized consumer product**: Does not promise out-of-the-box support for every Android OEM ROM, Linux desktop compositor, or random hardware quirk — if your device behaves differently, hand [`AGENTS.md`](AGENTS.md) to your Coding Agent and tailor it directly.
- **Not a WAN / cloud relay**: Strictly local/private network peer-to-peer.
- **Not a multi-tenant / shared-machine system**: Assumes a single trusted owner per cluster.

---

## What It Does (Reference Setup Verified on Windows 11 + macOS Apple Silicon + Android 16)

| Subsystem | Capabilities |
| :--- | :--- |
| **Low-Latency Software KVM** | Seamless 2D edge switching across Windows, macOS, and **zero-APK / non-root Android** (`/dev/uhid` via `uid=2000` ADB/Shizuku); live resolution & DPI auto-adaptation; Android portrait/landscape affine rotation & AOSP pointer velocity sync; per-target sensitivity curves & cross-OS hotkey remapping; **in-hook `<10 µs` panic chord (`Ctrl+Alt+Shift+Esc`) + 250 ms dead-man's-switch watchdog**; optional Windows official **`uiAccess="true"`** (`asInvoker`) workflow for crossing directly out of elevated fullscreen games without breaking WinFsp drive visibility. |
| **Multi-Device Audio Convergence** | **"Single headset for all devices"**: streams 48 kHz stereo PCM over encrypted Fast-Path UDP (`0x20`) into a pure-Rust Windows WASAPI jitter-buffered mixer; native **macOS 14.2+ CoreAudio Process Tap** (zero BlackHole/virtual drivers); native **Android 11–16 embedded DEX capture** via `app_process64` (zero APK/JDK); silence suppression, KVM focus ducking, lease watchdog, and **atomic remote speaker auto-mute on disconnect**. |
| **Cross-Device VFS & WinFsp Drives** | Mounts remote macOS & Android folders as native Windows drive letters via pure-Rust dynamic WinFsp ABI loading (zero `winfsp-sys`/`libclang`); same-device atomic renames (`0` bytes over LAN); `.lanx_trash` soft-delete safety net; Explorer thumbnail-storm mitigation (`FILE_ATTRIBUTE_OFFLINE`); offline metadata snapshot cache + queued `/.lanx/outbox/` delivery on reconnect. |
| **AI Agent Gateway (MCP / REST / CLI)** | `18` MCP tools (`list_devices`, `screenshot`, `clipboard`, `send_file`, `inject_input`, `exec_cmd`, `fs_*`, `config`, telemetry) over Streamable HTTP (`/mcp`) and stdio (`lanx mcp`), plus full REST/WS endpoints and CLI. |
| **Management Console, Tray & Power** | Zero-build offline **Neo-Brutalist Web Console** (`http://127.0.0.1:52691/`) with 2D topology drag-and-drop, audio mixer, WinFsp drive manager, and Wireless ADB assistant; monochrome focus-indicating Windows system tray (`lanx-tray.exe`) with dynamic menus & login autostart; unidirectional Windows → macOS AC-power-only activity keep-awake. |

---

## Embedded Web Console Preview

Zero-build offline Neo-Brutalist console embedded directly inside the single Rust binary (`http://127.0.0.1:52691/`), shown below with synthetic RFC 5737 preview data:

![LANX Topology & Device Management Console](docs/assets/console-topology.png)

![LANX Multi-Device Audio Mixer Console](docs/assets/console-audio-mixer.png)

---

## Security Model & Network Boundary (Read Before Running)

> **IMPORTANT**: `LANX` is designed strictly for **trusted private LANs** (home Wi-Fi/Ethernet) or **private authenticated overlays** (Tailscale/WireGuard). **Never expose port `52690` or `52691` to the public Internet**, and do not run it on untrusted public Wi-Fi.

- **Single-user full-trust mesh**: Every peer sharing the same `security.cluster_key` is mutually trusted (KVM input, exposed VFS roots, audio capture, clipboard). Do not share your `cluster_key` with others or install on shared multi-user PCs.
- **Encrypted transport**: `Argon2id`-stretched PSK + `XChaCha20-Poly1305` encrypted discovery + forward-secret `X25519` / `Ed25519` / `ChaCha20-Poly1305` Control, Bulk, and Fast-Path UDP streams.
- **Safe defaults enforced in code**:
  - Daemon startup and network initialization **hard-reject** empty or placeholder (`lanx_k1_CHANGE_ME_...`) cluster keys.
  - `security.agent_exec_enabled` defaults to **`false`** (opt-in locally per machine; remote peers cannot enable it via config patch).
  - `kvm.telemetry_redact_text_keys` defaults to **`true`**.
  - Local HTTP/WS/MCP gateway binds strictly to `127.0.0.1:52691` with `Host` DNS-rebinding & `Origin`/session-token CSRF protection.
- **Platform privileges**: Optional Windows `uiAccess="true"` creates a machine-local self-signed code-signing certificate (`CN=LANX Local UIAccess`) — personal workstations only; fully reversible via [`scripts/uninstall-windows-uiaccess.ps1`](scripts/uninstall-windows-uiaccess.ps1).

See [`SECURITY.md`](SECURITY.md) for the complete threat model and operational guidelines.

---

## Quick Start

### 1. Build & Initialize (Windows / macOS)

```bash
# Run full workspace test suite
cargo test --workspace --locked

# Build release binaries
cargo build --release -p lanx --locked

# Generate config.toml with a unique 256-bit cluster_key
./target/release/lanx init
```

Copy the generated `security.cluster_key` to your other trusted devices' `config.toml` (or pass via `LANX_CLUSTER_KEY`), then start the daemon:

```bash
# Foreground CLI daemon (Windows / macOS / Android)
./target/release/lanx up

# Windows windowless system-tray daemon
./target/release/lanx-tray.exe
```

Open the local management console at `http://127.0.0.1:52691/`, or attach an MCP-compatible AI Agent:

```json
{
  "mcpServers": {
    "lanx": {
      "command": "lanx",
      "args": ["mcp"]
    }
  }
}
```

### 2. Hand It to Your Coding Agent (Recommended Workflow)

Clone this repo and prompt your Coding Agent (Claude Code / Codex / Antigravity / Cursor):

> *"Read `AGENTS.md` and `docs/DEPLOY.md`. Set up and build `LANX` for my Windows desktop + macOS laptop + Android tablet on my home LAN, configure my monitor topology, and verify KVM, WinFsp drives, and audio convergence."*

> *"My Android device rotates its pointer coordinates strangely in landscape mode. Read `AGENTS.md` and `crates/lanx-pal/src/android.rs`, inspect `adb shell dumpsys input` on my device, add a regression test, and fix it."*

> *"Add a Linux Wayland receiver backend in `crates/lanx-pal/` following the `PlatformAdapter` trait in `crates/lanx-proto/src/traits.rs`."*

---

## Documentation Map

- [`AGENTS.md`](AGENTS.md) — **Start here for Coding Agents**: workspace map, trait seams, invariants, and safe test/deploy workflows
- [`SECURITY.md`](SECURITY.md) — Trust model, LAN-only boundaries, crypto summary, and platform privilege disclosures
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System topology, 8-crate DAG, and hook-safety architecture
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — Wire framing, capability negotiation, `config.toml` schema, REST/MCP/WS contracts
- [`docs/DEPLOY.md`](docs/DEPLOY.md) — Cross-platform build, macOS Apple Silicon deployment, and zero-APK Android musl/Zig deployment
- [`docs/WINDOWS_UIACCESS.md`](docs/WINDOWS_UIACCESS.md) — Official Windows `uiAccess="true"` setup for elevated fullscreen games with WinFsp preserved
- [`docs/AUDIO_CONVERGENCE.md`](docs/AUDIO_CONVERGENCE.md) — Multi-device audio streaming, WASAPI mixer, CoreAudio Process Tap, and Android DEX capture
- [`docs/VFS_AND_AGENT.md`](docs/VFS_AND_AGENT.md) — Cross-device VFS, `/.lanx/` Agent perception layer, WinFsp ABI, and 18 MCP tools
- [`docs/PLATFORM_NOTES.md`](docs/PLATFORM_NOTES.md) — Distilled real-hardware engineering invariants (DPI, Wi-Fi QoS, Android rotation/velocity, keep-awake)

---

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
