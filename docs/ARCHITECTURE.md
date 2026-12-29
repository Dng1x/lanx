# `lanx` — System Architecture

**`lanx`** (*LAN Cross-Device Interconnect*) is a lightweight, self-hosted, single-binary personal device mesh written in Rust for **Windows**, **macOS**, and **Android**.

It connects trusted personal machines on the same LAN automatically upon startup using a shared pre-shared key (`cluster_key`), providing **zero-approval streaming file transfer**, **clipboard & device-info sharing**, **low-latency cross-device KVM** (with edge switching, customizable acceleration curves, cross-OS hotkey remapping, and an unbreakable local panic hotkey), an **embedded zero-Electron Web UI**, and a **unified local Agent Gateway (MCP + REST + WebSocket)** on `127.0.0.1` so an AI agent on one machine can inspect, debug, and control every device on the LAN simultaneously.

---

## 1. Design Principles & Non-Goals

1. **Zero Ceremony for Personal Trust**: Devices sharing the same `cluster_key` authenticate mutually via ephemeral ECDH + PSK (`X25519` + `Argon2id` + `ChaCha20-Poly1305` + `BLAKE3`). There are **zero pairing codes, zero cloud accounts, and zero per-file or per-session approval popups**.
2. **No Forced Version Lockstep**: Unlike commercial tools (e.g., ASUS GlideX) that refuse connections when client versions differ, `lanx` separates transport framing from feature negotiation. Nodes compute `active_caps = local_caps ∩ remote_caps` during handshake and exchange self-describing named-field envelopes, allowing older and newer builds (or partial-feature nodes) to interoperate cleanly.
3. **100% Pure-Rust Crypto & Portable Build Graph**: Cross-compiling from Windows to macOS and `aarch64-linux-android` must never fail on CMake, Perl, NASM, OpenSSL, or `aws-lc-rs`/`ring` C build scripts. All cryptography, wire serialization, HTTP/WS/MCP serving, and embedded UI assets compile with zero C/C++ build-script dependencies.
4. **Strict Plane Separation (No Head-of-Line Blocking)**: Multi-gigabyte file transfers run on dedicated ticketed Bulk TCP streams, isolated at the OS socket buffer level from `TCP_NODELAY` Control/Key frames and Fast-Path UDP `MouseMove` datagrams.
5. **Input Hook Safety Above All**: OS input capture hooks (`WH_MOUSE_LL`/`WH_KEYBOARD_LL` on Windows, `CGEventTap` on macOS) run on an isolated real-time OS thread with lock-free atomics, an in-hook hardware panic chord, and an independent dead-man's-switch watchdog so a runtime stall or network drop can **never** brick local mouse/keyboard control.
6. **Non-Goals**: Multi-tenant ACLs, WAN relay servers, cloud sync, Electron/WebView desktop wrappers, or Android APK bloat where a clean `shell`-privileged daemon (`Shizuku` / Wireless ADB) suffices.

---

## 2. High-Level System Topology

```mermaid
flowchart TB
    subgraph Win["Windows Host (192.0.2.10)"]
        Agent["AI Agent (MCP stdio / HTTP)"]
        Browser["Browser (127.0.0.1:52691)"]
        subgraph WinDaemon["lanx daemon"]
            API["lanx-api + lanx-ui<br/>REST / WS / MCP (:52691)"]
            Core["lanx-core<br/>Config / File / Clip / RPC"]
            KVM["lanx-kvm<br/>Topology / Curves / Hotkeys / Telemetry"]
            PAL_W["lanx-pal (Win32)<br/>RawInput / LL Hooks / Panic / GDI"]
            Net["lanx-net<br/>NIC Filter / Beacon / PSK Split-Plane (:52690)"]
        end
        Agent <-->|"MCP / REST"| API
        Browser <-->|"HTTP / WS"| API
        API <--> Core
        Core <--> KVM
        Core <--> PAL_W
        KVM <--> PAL_W
        Core <--> Net
        KVM <-->|"Fast-Path UDP / Ctrl TCP"| Net
    end

    subgraph Mac["macOS Peer (192.0.2.20)"]
        MacDaemon["lanx daemon<br/>CGEventTap + CoreGraphics + Net (:52690)"]
    end

    subgraph And["Android Peer (192.0.2.30 — Shizuku / ADB uid 2000)"]
        AndDaemon["lanx daemon<br/>/dev/uhid + screencap + Binder helper + Net (:52690)"]
    end

    Net <==>|"PSK Encrypted LAN Mesh<br/>UDP Discovery + Fast KVM | Ctrl TCP | Bulk TCP"| MacDaemon
    Net <==>|"PSK Encrypted LAN Mesh<br/>UDP Discovery + Fast KVM | Ctrl TCP | Bulk TCP"| AndDaemon
    MacDaemon <==>|"Full Mesh Peer-to-Peer"| AndDaemon
```

Every node runs the **exact same `lanx` binary architecture** as a peer in a full LAN mesh:
- Any desktop (or Android via port-forward) can open `http://127.0.0.1:52691` or attach an AI agent via `lanx mcp`.
- Requests targeting a remote `device` (`"macbook"`, `"pixel-9"`, or a `NodeId`) are transparently dispatched over the encrypted mesh by `lanx-core` and executed on the target peer.

---

## 3. Cargo Workspace & Crate Graph (Parallel-Worker Ready)

To allow **3–4 parallel coding workers** to implement subsystems simultaneously with **zero merge conflicts** and **independent per-crate `cargo test` execution**, all shared wire schemas, configuration models, HID constants, and cross-crate traits live in a foundational leaf crate: **`crates/lanx-proto`**.

### 3.1 Workspace Directory Layout

```text
lanx/
├── Cargo.toml                  # Workspace root & single source of truth for dependency versions
├── AGENTS.md                   # Coding Agent guide & engineering invariants
├── SECURITY.md                 # Threat model, LAN-only boundaries & privilege disclosures
├── docs/
│   ├── ARCHITECTURE.md
│   ├── PROTOCOL.md
│   ├── DEPLOY.md
│   ├── AUDIO_CONVERGENCE.md
│   ├── VFS_AND_AGENT.md
│   ├── WINDOWS_UIACCESS.md
│   └── PLATFORM_NOTES.md
├── scripts/                    # Cross-compile, Android DEX/ADB deploy, Windows UIAccess scripts
├── crates/
│   ├── lanx-proto/             # Shared DTOs, wire framing, config structs, capabilities,
│   │                           # HID usage tables, cross-crate traits, and in-memory mocks
│   ├── lanx-net/               # NIC filter, UDP discovery, X25519+PSK handshake,
│   │                           # Control TCP, Bulk TCP, Fast-Path UDP (`MeshTransport` impl)
│   ├── lanx-pal/               # OS Platform Abstraction Layer (Windows, macOS, Android, Mock)
│   ├── lanx-kvm/               # 2D topology, edge switching, sensitivity curves, hotkey
│   │                           # remapper, panic watchdog, input telemetry tap
│   ├── lanx-core/              # Hot-reload ConfigStore, FileTransferManager, ClipboardSync,
│   │                           # cross-peer RPC router (`EngineControl` impl)
│   ├── lanx-ui/                # Zero-build Vanilla ES2022 + Canvas Web UI (`rust-embed`)
│   └── lanx-api/               # Local 127.0.0.1:52691 Axum server (REST, WS, MCP HTTP + stdio)
├── bins/
│   └── lanx/                   # Unified CLI + daemon entrypoint (`lanx up`, `lanx mcp`, ...)
└── tests/
    └── phase1_loopback.rs      # Multi-node end-to-end loopback integration suite
```

### 3.2 Crate Dependency DAG

```mermaid
graph TD
    BIN["bins/lanx"] --> CORE["lanx-core"]
    BIN --> NET["lanx-net"]
    BIN --> PAL["lanx-pal"]
    BIN --> KVM["lanx-kvm"]
    BIN --> API["lanx-api"]
    BIN --> PROTO["lanx-proto"]

    API --> PROTO
    API --> UI["lanx-ui"]

    CORE --> PROTO
    CORE --> KVM

    KVM --> PROTO

    NET --> PROTO
    PAL --> PROTO
```

### 3.3 Strict Crate Boundaries & Trait Seams

Notice in the DAG above that **`lanx-net`, `lanx-pal`, `lanx-core`, and `lanx-api` do NOT depend on each other's concrete implementations**. They communicate exclusively through three object-safe traits defined in `crates/lanx-proto`:

| Trait (in `lanx-proto`) | Implemented By | Consumed By | Mock in `lanx-proto::mock` |
|---|---|---|---|
| `MeshTransport` | `lanx-net::NetManager` | `lanx-core`, `lanx-kvm` | `InMemoryMesh` (simulates N LAN peers, packet loss, capability subsets) |
| `PlatformAdapter` | `lanx-pal::OsPlatform` (`WinPal`, `MacPal`, `AndroidPal`) | `lanx-core`, `lanx-kvm` | `VirtualPlatform` (in-memory clipboard, synthetic screen PNG, virtual cursor/HID sink) |
| `EngineControl` | `lanx-core::LanxEngine` | `lanx-api`, `bins/lanx` | `MockEngine` (deterministic canned + stateful responses for REST/WS/MCP/UI tests) |

**Why this matters for parallel execution:**
- **Worker 1 (`lanx-net`)** never edits `lanx-core`, `lanx-pal`, or `lanx-api`.
- **Worker 2 (`lanx-core` + `lanx-pal`)** tests file streaming, config hot-reload, clipboard, screenshots, and remote RPC forwarding over `InMemoryMesh` without waiting for `lanx-net` sockets.
- **Worker 3 (`lanx-api` + `lanx-ui`)** builds and tests all REST endpoints, WebSocket streams, MCP HTTP/stdio tools, and Web UI assets against `MockEngine` without waiting for `lanx-core` or `lanx-net`.
- **Worker 4 (`bins/lanx` + `tests/`)** wires concrete types in `bins/lanx/src/main.rs` and runs multi-daemon loopback integration tests.

---

## 4. Module Breakdown by Crate

### 4.1 `crates/lanx-proto` (Foundation & Contracts)
- `id`: `NodeId` (16-byte short fingerprint derived from `Ed25519` public key, formatted `n-<16hex>`), `TransferId`, `TraceId`.
- `caps`: `Capability`, `CapabilitySet`, `NegotiatedCaps` intersection logic, well-known capability constants (`cap::FILE_STREAM`, `cap::CLIPBOARD_TEXT`, `cap::CLIPBOARD_IMAGE`, `cap::KVM_INPUT`, `cap::KVM_TELEMETRY`, `cap::AGENT_EXEC`, `cap::AGENT_SCREENSHOT`, `cap::AGENT_CONFIG`, `cap::AGENT_INJECT`).
- `wire`: `Envelope` (named-field MessagePack via `rmp-serde`), `KvmFrame` (compact binary codec), `DiscoveryPacket` codec.
- `config`: `LanxConfig` (TOML + JSON serialization, validation, RFC 7396 JSON Merge Patch helper, diff classifier).
- `hid`: Canonical USB HID Usage Page `0x07` (Keyboard) & `0x0C` (Consumer) keycodes, `ModifierMask`, chord parser (`"Ctrl+Alt+Shift+Escape"`).
- `rpc`: Request/response payloads for peer-to-peer and Agent Gateway operations (`DeviceSummary`, `TransferProgress`, `ExecRequest`, `ExecResult`, `ScreenshotData`, `InputInjectSpec`, `InputTelemetryRecord`).
- `traits` & `mock`: `MeshTransport`, `PlatformAdapter`, `KvmBackend`, `EngineControl`, plus `InMemoryMesh`, `VirtualPlatform`, and `MockEngine`.

### 4.2 `crates/lanx-net` (Discovery & Split-Plane PSK Transport)
- `nic`: Cross-platform interface enumeration (`if-addrs`), virtual/VPN/TUN exclusion pipeline (Clash Fake-IP `198.18.0.0/15`, WSL/Hyper-V/Docker/VMware, macOS `utun*`/`awdl*`, Android `tun*`/`rmnet*`), and NIC scoring.
- `discovery`: Per-interface UDP socket binder (`:52690`), `XChaCha20-Poly1305` encrypted beacon broadcaster (directed subnet broadcast + explicit per-NIC multicast `239.255.82.88`), static peer prober, last-known-good peer cache, and glare-free tie-breaking dial scheduler.
- `crypto`: `Argon2id` startup key stretching (`cluster_key` -> `cluster_psk`), persistent `Ed25519` node identity keypair, 2-RTT `X25519 + PSK` transcript-bound handshake, `BLAKE3` directional session key schedule, and sliding-window UDP anti-replay filter.
- `control`: Encrypted length-delimited `TCP_NODELAY` session writer/reader, heartbeat RTT monitor, capability intersection attachment.
- `bulk`: One-time `BulkTicket` registry, dedicated high-throughput TCP stream opener/acceptor (`256 KiB` encrypted chunks) isolated from Control TCP.
- `fastpath`: Encrypted UDP KVM datagram sender/receiver (`:52690`), UDP reachability probe, and automatic seamless fallback to coalesced Control TCP frames when UDP is blocked.

### 4.3 `crates/lanx-pal` (Platform Abstraction Layer)
Selected via compile-time `#[cfg(...)]` modules behind a unified `OsPlatform` struct:
- **Phase 1 Capabilities (All Platforms)**:
  - `device_info`: Hostname, OS version, CPU/RAM summary, battery level (if portable), display list (logical & physical pixel dimensions + DPI scale factor), local LAN IPs.
  - `clipboard`: Text + PNG image get/set (`arboard` on Windows/macOS; `cmd clipboard` / Binder helper on Android).
  - `screenshot`: Captures specified display to PNG bytes in memory with native physical & logical dimensions (`BitBlt` + `png` on Windows; `CGDisplayCreateImage` / `screencapture -x -t png -` on macOS; `screencap -p` stdout pipe on Android).
  - `exec`: Asynchronous subprocess runner (`cmd.exe` / `powershell` or direct argv on Windows, `/bin/sh` or direct argv on macOS/Android) with working directory, environment overrides, hard timeout kill, and bounded stdout/stderr ring capture.
- **Phase 2 & 3 Capabilities (KVM Input Capture & Injection)**:
  - Detailed in Section 5 below.

### 4.4 `crates/lanx-kvm` (Topology, Curves, Remapping & Telemetry)
Pure cross-platform state machines and math (100% testable without real displays):
- `topology`: 2D virtual canvas (`ScreenRect` in logical coordinates) + simple neighbor alias resolver (`left`/`right`/`top`/`bottom`), edge dwell/pressure barrier, corner deadzones, cursor entry coordinate mapping across different monitor resolutions/DPIs.
- `curves`: Stateful per-target motion processor (`linear`, `power`, `sigmoid`) with `f64` sub-pixel remainder accumulators (`rem_x`, `rem_y`) and scroll wheel gain/polarity normalization.
- `remap`: Ordered rule engine matching `(source_os, target_os, modifiers, hid_usage)` -> transformed chord/sequence (e.g., Windows `Ctrl+C/V/X/Z/A/F` -> macOS `Cmd+...`, mouse side buttons -> Android `BACK`/`HOME`), tracking held-key remappings so `KeyUp` always releases the exact transformed key that `KeyDown` pressed!
- `telemetry`: Lock-free bounded ring buffer (`4096` records, zero overhead when no subscriber is attached) correlating local `Captured` + `Transformed` records with remote `TelemetryAck` packets via `trace_id`, plus live rolling latency/gain statistics.
- `watchdog`: Coordinates with `lanx-pal`'s real-time hook thread; forces local input reclamation on peer disconnect, high RTT stall, or missed router heartbeat.

### 4.5 `crates/lanx-core` (Daemon Engine)
- `config_store`: Loads/creates `config.toml` (auto-generating a 256-bit `cluster_key` on `lanx init` if absent), watches file edits via `notify`, applies validated `patch_config` (RFC 7396 JSON Merge Patch) atomically via temp-file + rename, increments monotonic `generation: u64`, and broadcasts updates over `tokio::sync::watch`.
- `transfer`: Zero-approval streaming `FileTransferManager`. Handles single files and recursive folders, strict relative-path sanitization, `.lanx.part` temporary staging, streaming `BLAKE3` digest verification, conflict suffixing (`report (1).pdf`), and non-blocking progress telemetry.
- `clipboard_sync`: Optional automatic push-on-change (with origin loop suppression via `blake3` content hash) + explicit on-demand remote read/write.
- `rpc_router`: Implements `EngineControl`. Executes requests locally when `device` matches `self`, or routes typed envelopes over `MeshTransport` when `device` targets any LAN peer (including peer-A -> peer-B relayed `send_file`).

### 4.6 `crates/lanx-api` & `crates/lanx-ui` (Local Agent Gateway & Web UI)
- Bound strictly to `127.0.0.1:52691` by default (`axum`).
- **REST API (`/api/v1/*`)** & **WebSocket (`/api/v1/ws`)** for live events and telemetry streaming.
- **MCP Server**:
  - **Streamable HTTP (`POST /mcp`, `GET /mcp`)** served directly by the running daemon (MCP `2025-03-26` specification).
  - **Stdio Bridge (`lanx mcp`)**: Lightweight JSON-RPC stdio-to-`127.0.0.1:52691/mcp` forwarder built using `hyper` (no TLS bloat), allowing any stdio-based MCP host (Claude Code, Cursor, Antigravity, Codex) to connect with `{"command": "lanx", "args": ["mcp"]}`.
- **Embedded Web UI (`lanx-ui`)**:
  - Embedded at compile time via `rust-embed` (with live disk reload when `LANX_UI_DEV_DIR` is set during development).
  - Built with clean **Vanilla ES2022 modules + modern CSS + HTML5 `<canvas>`** — zero Electron, zero Node/npm build requirement for `cargo build`.
  - Four focused panels:
    1. **Mesh & Topology**: Live peer cards (OS, RTT, capabilities, IP) + interactive drag-and-drop 2D screen layout canvas.
    2. **Mouse & Hotkeys**: Real-time acceleration curve graph (`v_out` vs `v_in`), live sensitivity/dwell sliders (backed by debounced `PATCH /api/v1/config`), and OS hotkey remap presets/rules.
    3. **Drop & Clipboard**: Drag-and-drop zero-approval file/folder sender to any peer with live MB/s progress bars + one-click cross-device clipboard inspector.
    4. **Live Telemetry**: Real-time input capture vs remote injection inspector (`dx_raw -> dx_out -> remote cursor_after` + one-way µs latency) for interactive tuning.

---

## 5. Platform Adapter Deep Dive

### 5.1 Windows (`lanx-pal::windows`)
- **Input Capture**: Dedicated Win32 message-pump OS thread (`THREAD_PRIORITY_HIGHEST`) creating a message-only window registered for `WM_INPUT` (`RIDEV_INPUTSINK` raw unaccelerated mouse deltas) alongside `SetWindowsHookExW(WH_MOUSE_LL)` and `SetWindowsHookExW(WH_KEYBOARD_LL)` to swallow local input when `active_target != LOCAL` while parking the hidden cursor cleanly inside a 1×1 anchor rect (`ClipCursor`).
- **Input Injection**: `SendInput` (`MOUSEEVENTF_MOVE` relative or `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` normalized across multi-monitor virtual screen, `MOUSEEVENTF_HWHEEL`/`WHEEL`, `KEYEVENTF_SCANCODE` translated from USB HID Usage Page `0x07`).
- **DPI Awareness**: Calls `SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)` at startup so physical pixel coordinates, `EnumDisplayMonitors`, and `BitBlt` screenshots never suffer DPI virtualization scaling bugs.

### 5.2 macOS (`lanx-pal::macos`)
- **Permissions**: Checks `AXIsProcessTrustedWithOptions` (Accessibility for `CGEventTap` / `CGEventPost`) and `CGPreflightScreenCaptureAccess` (Screen Recording for `CGDisplayCreateImage`), surfacing clear status flags in `device.info` (`permissions: { accessibility: bool, screen_recording: bool }`) so the Web UI and AI Agent immediately know if macOS TCC permission needs toggling.
- **Input Capture**: Dedicated `CFRunLoop` OS thread running `CGEventTapCreate(kCGHIDEventTap, kCGHeadInsertEventTap, kCGEventTapOptionDefault, ...)`. When switching to a remote target, calls `CGAssociateMouseAndMouseCursorPosition(false)` and `CGDisplayHideCursor` to freeze local cursor movement while continuing to read raw `kCGMouseEventDeltaX` / `DeltaY` and trackpad smooth scroll `kCGScrollWheelEventPointDeltaAxis1` / `Axis2`. Also handles `kCGEventTapDisabledByTimeout` by immediately re-enabling the tap and falling back to `LOCAL` if unhealthy.
- **Input Injection**: `CGEventCreateMouseEvent` / `CGEventCreateScrollWheelEvent2` / `CGEventCreateKeyboardEvent` posted to `kCGHIDEventTap` with explicit `CGEventFlags` modifier synchronization.

### 5.3 Android (`lanx-pal::android` — Shizuku / Wireless ADB `uid 2000`)
Android requires **zero root (`su`)** and **zero heavy APK**. Running as `shell` (`uid 2000`) via Wireless ADB or Shizuku (`rish`):
- **Primary KVM Injection (`/dev/uhid` Native Linux Kernel HID)**:
  - `uid 2000` (`AID_SHELL`) belongs to group `uhid` (`AID_UHID = 3011`) in AOSP.
  - `lanx` opens `/dev/uhid` directly from Rust and registers two virtual composite HID devices via `UHID_CREATE2`:
    1. **LANX Virtual Keyboard + Consumer Control** (full 104-key boot/NKRO report + media/navigation keys `HOME`, `BACK`, `APP_SWITCH`, `VOLUME`).
    2. **LANX Virtual Mouse** (5 buttons + 16-bit relative `dx`/`dy` + vertical/horizontal wheel).
  - Android's native `InputReader` + `SurfaceFlinger` renders a hardware-accelerated system mouse pointer with sub-millisecond kernel latency and zero Java IPC overhead!
- **Fallback Injection & Privileged Services (`lanx-helper.dex` via `app_process` — Optional Automatic Fallback)**:
  - On restrictive OEM ROMs where `/dev/uhid` access is gated or for absolute touch injection (`inject_input` tap/swipe coordinates) and background Android 10+ clipboard access:
  - `lanx` spawns a persistent lightweight `app_process` companion (`uid 2000` as package `com.android.shell`) communicating over a local anonymous pipe (`stdin`/`stdout` binary frames), invoking `InputManager.injectInputEvent` (avoiding the 80–150 ms JVM startup cost of running `input tap` per event!) and `IClipboard` Binder calls.
- **Screenshots & Files**:
  - Screenshots run `screencap -p` piped directly to memory (or `SurfaceControl` via helper).
  - Incoming files stream directly to `/sdcard/Download/Lanx/` followed by `MediaScanner` broadcast so files appear immediately in Android Files/Gallery.
- **NIC Filtering on Android**: Explicitly ignores cellular interfaces (`rmnet*`, `ccmni*`) and VPNs (`tun*`, `wg*`) while allowing `wlan*`, USB Ethernet `eth*`, and hotspot/USB-tether interfaces (`ap*`, `swlan*`, `rndis*`).

---

## 6. Security & Local Gateway Protection Model

### 6.1 LAN Cluster Authentication & Encryption
1. **Cluster Key (`cluster_key`)**: Configured in `config.toml` or `LANX_CLUSTER_KEY` env var. `lanx init` generates a high-entropy 256-bit key (`lanx_k1_<43-char-base64url>`).
2. **Startup Key Stretching**: At config load, `cluster_key` is stretched once via **Argon2id** (`m = 19456 KiB, t = 2, p = 1`, deterministic domain salt `"lanx.cluster.psk.v1"`) into a 32-byte `cluster_psk` (~25 ms once at startup). Even a human-memorable passphrase resists offline dictionary attacks against captured LAN packets.
3. **Private Discovery**: UDP beacons are encrypted with `XChaCha20-Poly1305` under a subkey derived from `cluster_psk`. Bystanders on shared Wi-Fi cannot read device names, OS versions, or capabilities, and wrong-cluster nodes are rejected in `O(1)` before any TCP socket is opened.
4. **Forward-Secret Session Keys**: Every peer session performs a 2-RTT mutual **ephemeral X25519 + `cluster_psk` + persistent `Ed25519` `NodeId`** transcript-bound handshake, deriving distinct `ChaCha20-Poly1305` keys for C2S Control, S2C Control, C2S Fast-Path UDP, S2C Fast-Path UDP, and Bulk stream tickets. Compromising `cluster_key` in the future cannot decrypt recorded past sessions.

### 6.2 Local `127.0.0.1:52691` Gateway Hardening
Because the Agent Gateway exposes `exec_cmd`, `inject_input`, and `patch_config` on `127.0.0.1:52691`, `lanx-api` enforces **Drive-By Browser (CSRF & DNS-Rebinding) Immunity** with zero friction for local CLI/MCP tools:
1. **Loopback Bind Only**: Socket binds strictly to `127.0.0.1` (never `0.0.0.0` unless explicitly enabled with a bearer token).
2. **`Host` Header Allowlist**: Rejects any HTTP/WS request whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>` (`403 Forbidden`), defeating DNS-rebinding attacks completely.
3. **`Origin` & Custom Header Gate**:
   - Cross-origin browser requests always carry an `Origin` header; any request with an `Origin` not matching `http://127.0.0.1:<port>` or `http://localhost:<port>` is rejected (`403 Forbidden`), and CORS headers are never emitted.
   - Mutating `POST`/`PATCH`/`DELETE` requests and WebSocket upgrades from the embedded Web UI include a per-daemon-boot token injected into `/` (`X-Lanx-Session`), while local non-browser clients (`lanx mcp`, CLI, `curl`) omit `Origin` and optionally authenticate via `~/.local/share/lanx/api.token` (`0600` / user ACL) when `security.local_api_require_token = true`.

---

## 7. Ironclad Panic-Key & Input Hook Safety Architecture

Capturing local mouse and keyboard events is the single highest-risk operation in any KVM tool. `lanx` guarantees local desktop control can **always** be reclaimed in **< 1 millisecond**, even if the Tokio async runtime deadlocks, panics, or loses Wi-Fi mid-drag:

```mermaid
sequenceDiagram
    participant HW as OS Kernel (Win32 LL Hook / macOS CGEventTap)
    participant RT as Dedicated Real-Time Hook Thread (No Locks/Async)
    participant Gate as AtomicKvmGate (SeqCst Atomics)
    participant WD as Independent OS Watchdog Thread (100ms tick)
    participant Async as Tokio KVM Router + Network

    HW->>RT: Key / Mouse Event
    alt Chord == Panic Key (Default: Ctrl+Alt+Shift+Esc)
        RT->>Gate: store(ACTIVE = LOCAL, cooldown = 2000ms)
        RT->>HW: Unlock/Show Cursor immediately + Pass event to local OS
        RT--)Async: try_send(ResetAllRemoteInputs)
    else ACTIVE == LOCAL
        RT->>HW: Pass event through untouched (< 2 µs)
    else ACTIVE == REMOTE_SLOT
        RT--)Async: RingBuffer::try_push(RawInputEvent)
        RT->>HW: Suppress local OS delivery
    end

    loop Every 100ms
        WD->>Gate: Check (now - last_tokio_heartbeat_ns > 250ms) OR !peer_alive
        opt Router stalled or peer disconnected
            WD->>Gate: store(ACTIVE = LOCAL)
            WD->>HW: Emergency Cursor Unlock + Restore Local Control
        end
    end
```

### Four Safety Invariants
1. **Zero Locks & Zero Blocking in OS Hook Callback**: `WH_MOUSE_LL`/`WH_KEYBOARD_LL` and `CGEventTap` callbacks read only `AtomicU8` / `AtomicU64` fields in `AtomicKvmGate` and push events via non-blocking `try_send` to a pre-allocated ring buffer. Callback execution stays under **10 µs** (4 orders of magnitude below Windows' `LowLevelHooksTimeout`).
2. **In-Hook Hard Panic Chord (`Ctrl + Alt + Shift + Escape`)**: Present on 100% of keyboards (Windows, MacBook, 60% compact), never intercepted by Windows SAS or macOS Force Quit, and evaluated **inside the synchronous hook thread before any suppression check**. Pressing it flips `ACTIVE = LOCAL` atomically, frees cursor clipping, queues `ResetAllInputs` to release any held remote keys/buttons, and suppresses edge-switching for `2000 ms`.
3. **250 ms Dead-Man's-Switch OS Thread**: A tiny standalone `std::thread` (outside Tokio) monitors `last_router_heartbeat_ns` and peer socket health every `100 ms`. If Tokio stalls or the remote peer drops, local cursor/keyboard control is restored automatically within `<= 250 ms`.
4. **Clean Stuck-Key Prevention**: Every screen transition (`LeaveScreen`), panic trigger, config reload, or disconnect sends `ResetAllInputs` (and tracks pressed HID scan codes on the receiver side so the receiver automatically synthesizes `KeyUp` / `MouseButtonUp` for every still-held input if a peer disconnects abruptly!).
