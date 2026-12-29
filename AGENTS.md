# AGENTS.md — Coding Agent Guide for `LANX`

This file is written specifically for **Coding Agents** (Claude Code, Codex, Antigravity, Cursor, etc.) asked to adapt, debug, extend, or deploy `LANX` for a user's personal desk.

`LANX` is intentionally built as **malleable personal software**: a pure-Rust, zero-C-build, zero-frontend-build LAN device mesh. Instead of trying to generalize every OEM quirk upfront, the architecture keeps boundaries sharp so an agent can safely customize it for the user's actual hardware.

---

## 1. Workspace Map & Dependency DAG

```text
Cargo.toml                    # Workspace root (MIT OR Apache-2.0, zero C/OpenSSL/ring deps)
├── crates/lanx-proto/        # Leaf crate: DTOs, wire codecs, config schema, HID tables, traits, mocks
├── crates/lanx-net/          # NIC filter, encrypted UDP discovery, X25519+Argon2id+ChaCha20 split-plane
├── crates/lanx-pal/          # OS Platform Abstraction Layer (Windows, macOS, Android, Fallback)
├── crates/lanx-kvm/          # 2D topology, edge switching, sensitivity curves, hotkey remap, telemetry
├── crates/lanx-core/         # Engine, ConfigStore, VFS, WinFsp, WASAPI audio mixer, Win tray, ADB helper
├── crates/lanx-ui/           # Zero-build Vanilla HTML/CSS/ES2022 console embedded via rust-embed
├── crates/lanx-api/          # Local 127.0.0.1:52691 Axum server (REST, WS, MCP HTTP + stdio proxy)
├── bins/lanx/                # Unified CLI (`lanx`), windowless Windows tray (`lanx-tray`), loopback tests
├── scripts/                  # Android musl/Zig linker, DEX assembler, ADB deploy, Windows UIAccess scripts
└── docs/                     # Architecture, protocol, deployment, audio, VFS, UIAccess, platform invariants
```

### Trait Seams (Why Crates Can Be Modified & Tested Independently)
`lanx-net`, `lanx-pal`, `lanx-core`, and `lanx-api` do **not** depend on each other's concrete implementations — they bind through traits in `crates/lanx-proto/src/traits.rs`:
- `MeshTransport` (`lanx-net::NetManager` | mock: `lanx_proto::mock::InMemoryMesh`)
- `PlatformAdapter` (`lanx-pal::OsPlatform` | mock: `lanx_proto::mock::VirtualPlatform`)
- `EngineControl` (`lanx-core::LanxEngine` | mock: `lanx_proto::mock::MockEngine`)

---

## 2. "Where to Touch" Task Routing Table

| User Request / Hardware Quirk | Primary Files to Inspect & Edit |
| :--- | :--- |
| Windows mouse/keyboard capture, cursor hiding, DPI, elevated game UIPI | `crates/lanx-pal/src/windows.rs`, `scripts/install-windows-uiaccess.ps1`, `docs/WINDOWS_UIACCESS.md` |
| macOS `CGEventTap`, display scaling, CoreAudio Process Tap, AC keep-awake | `crates/lanx-pal/src/macos.rs`, `crates/lanx-pal/src/macos_audio_tap.m`, `crates/lanx-pal/build.rs` |
| Android `/dev/uhid`, orientation/rotation matrix, AOSP velocity sync, audio DEX | `crates/lanx-pal/src/android.rs`, `scripts/build_android_audio_dex.py`, `crates/lanx-core/src/android_adb.rs` |
| Adding a new platform backend (e.g. Linux Wayland/X11) | `crates/lanx-pal/src/lib.rs`, `crates/lanx-pal/src/fallback.rs`, `crates/lanx-proto/src/traits.rs` |
| Screen edge crossing, multi-monitor anchoring, curves, hotkey remapping | `crates/lanx-kvm/src/{topology.rs,curves.rs,remap.rs,lib.rs}`, `crates/lanx-core/src/kvm_bridge.rs` |
| Multi-device audio mixing, WASAPI output, focus ducking, disconnect auto-mute | `crates/lanx-core/src/audio/{mixer.rs,service.rs,win_wasapi.rs}` |
| Remote VFS roots, `/.lanx/` perception files, offline cache, WinFsp drives | `crates/lanx-core/src/{vfs.rs,mounts.rs,engine/vfs.rs}`, `crates/lanx-core/src/winfsp/{abi.rs,fs.rs,mod.rs}` |
| Config fields, validation, RFC 7396 merge patch, backward compatibility | `crates/lanx-proto/src/config.rs`, `crates/lanx-core/src/config_store.rs` |
| Web Console UI, Neo-Brutalist theme, topology canvas, audio mixer UI | `crates/lanx-ui/assets/{index.html,styles.css,app.js,topology.js,curves.js}` (no npm/bundler!) |
| Windows system tray icon / dynamic menu / autostart | `crates/lanx-core/src/{win_tray.rs,win_autostart.rs}`, `bins/lanx/src/{daemon.rs,autostart.rs,single_instance.rs}` |
| REST API, WebSocket events, or MCP tools | `crates/lanx-api/src/{rest.rs,mcp_http.rs,mcp_stdio.rs,ws.rs,security.rs}` |
| Discovery, NIC filtering, QoS, encryption, split-plane UDP/TCP | `crates/lanx-net/src/{nic.rs,discovery.rs,crypto.rs,control.rs,bulk.rs,fastpath.rs,manager.rs}` |

---

## 3. Hard Engineering Invariants (Do Not Break)

1. **Zero C/CMake/OpenSSL Dependency Discipline**:
   - Keep `Cargo.toml` free of `openssl`, `ring`, `aws-lc-rs`, `reqwest`, `winfsp-sys`, or C/C++ build-script dependencies (`blake3` must keep `features = ["std", "pure"]`). Only `crates/lanx-pal/src/macos_audio_tap.m` compiles with `/usr/bin/clang -fobjc-arc`, strictly gated to `target_os = "macos"`.
   - Do not add crates unless truly unavoidable; preserve fast Windows → Android static `aarch64-unknown-linux-musl` cross-compilation.
2. **Coordinate-Space Invariant**:
   - **macOS** (`CGEventGetLocation` / `CGDisplayBounds`) operates in **logical points**.
   - **Windows** (Per-Monitor DPI v2 `GetCursorPos`) and **Android** (`dumpsys window displays` `cur=` / `InputDispatcher`) operate in **physical pixels**.
   - Every coordinate conversion in `topology.rs` and `kvm_bridge.rs` must branch explicitly on `PlatformKind::Macos` vs non-macOS.
3. **KVM Hot-Path & OS Hook Safety**:
   - Low-level input hooks (`WH_MOUSE_LL`/`WH_KEYBOARD_LL`, `CGEventTap`) must stay lock-free, non-blocking, and `<10 µs`, reading only `AtomicKvmGate` atomics. Never move blocking I/O or subprocess spawns into `KvmBridge::run_loop`.
   - Preserve the in-hook panic chord (`Ctrl+Alt+Shift+Escape`) and 250 ms independent watchdog thread.
   - `MeshEvent::PeerUpdated` (from RTT heartbeats) must stay a no-op in `KvmBridge::run_loop`; display changes arrive via the off-hot-path display watcher and `msg_type::DEVICE_INFO`.
4. **Security Boundaries**:
   - Never weaken `SecurityConfig::validate_runtime_key` (rejects empty and `lanx_k1_CHANGE_ME_GENERATED_BY_LANX_INIT` placeholder keys).
   - Keep `security.agent_exec_enabled` defaulting to `false`, and never allow remote `AGENT_PATCH_CONFIG` RPCs to enable `agent_exec_enabled` on another peer.
   - Keep `kvm.telemetry_redact_text_keys` defaulting to `true`.
   - Keep `lanx-api` bound to `127.0.0.1` by default with `Host` and `Origin`/`X-Lanx-Session` checks intact.
5. **Windows Specifics**:
   - Keep Win32 windows on dedicated OS message-pump threads (`lanx-win-kvm-capture`, `lanx-win-tray`), never on Tokio worker threads. Never use `HWND_MESSAGE` for the tray window (misses `TaskbarCreated` / `WM_SETTINGCHANGE`). Keep `LWA_ALPHA = 1` on the 1×1 cursor-hider window.
   - Preserve compile-time WinFsp ABI struct-size assertions in `crates/lanx-core/src/winfsp/abi.rs`.
   - Keep workspace `target/release/lanx-tray.exe` free of `uiAccess="true"` so local dev builds and `cargo test` run outside `Program Files`; apply `scripts/lanx-tray.uiaccess.manifest` only to the signed installed copy via `scripts/install-windows-uiaccess.ps1`.
   - Keep PowerShell scripts under `scripts/*.ps1` pure ASCII for Windows PowerShell 5.1 compatibility.
6. **macOS Specifics**:
   - On Apple Silicon, never overwrite a running `lanx` binary in place with `cp -f` (triggers code-signature `SIGKILL`). Stage to `lanx.new` and swap atomically with `mv -f`.
7. **Frontend (`crates/lanx-ui/assets/`)**:
   - Zero build step, zero external CDNs, 100% offline. Keep `node --check` clean on all `.js` files. Existing visual design follows Neo-Brutalism (no gradients, no `backdrop-filter`, no blurred shadows, `2px` geometric SVGs instead of emoji).

---

## 4. Safe Build, Test & Verification Commands

Before modifying or testing on a user's live machine:
- **Never kill, bind, or disturb a running user daemon on ports `52690` / `52691`**, and **never read or commit the user's real `config.toml` / `identity.key` / `cluster_key`**.
- All tests use ephemeral ports (`127.0.0.1:0`) and temporary directories.

```bash
# Full workspace test suite (0 warnings expected)
cargo test --workspace --locked

# Android PAL unit tests on host
cargo test --features android-pal -p lanx-pal --locked

# Android static ARM64 musl cross-check (no NDK needed when target is installed)
cargo check --target aarch64-unknown-linux-musl --features android-pal -p lanx-pal -p lanx-core -p lanx-kvm --locked

# Frontend JS syntax check
node --check crates/lanx-ui/assets/app.js
node --check crates/lanx-ui/assets/topology.js
node --check crates/lanx-ui/assets/curves.js
```

For cross-platform release builds and deployment runbooks (Windows UIAccess, macOS Apple Silicon, Android Zig musl + Wireless ADB), see [`docs/DEPLOY.md`](docs/DEPLOY.md).
