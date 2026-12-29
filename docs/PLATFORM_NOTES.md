# Platform & Real-Hardware Engineering Notes

This document distills the subtle OS behaviors and verified invariants encountered when running `LANX` on real Windows, macOS, and Android hardware. Keep these invariants in mind when modifying `lanx-pal`, `lanx-kvm`, `lanx-net`, or `lanx-core`.

---

## 1. Coordinate Spaces & Live Display Adaptation

- **Mixed OS Coordinate Spaces**:
  - **macOS** (`CGEventGetLocation` / `CGDisplayBounds`) operates in **logical points** (for example `1440×900` or `2560×1440` logical).
  - **Windows** (`PerMonitorV2` `GetCursorPos`) and **Android** (`dumpsys window displays` `cur=` / `InputDispatcher`) operate in **physical pixels**.
  - Every coordinate conversion in [`crates/lanx-kvm/src/topology.rs`](../crates/lanx-kvm/src/topology.rs) and [`crates/lanx-core/src/kvm_bridge.rs`](../crates/lanx-core/src/kvm_bridge.rs) branches explicitly on `PlatformKind::Macos` vs non-macOS.
- **Authoritative Edge Return & Multi-Monitor Seams**:
  - `TelemetryAck` reports `(cursor_x, cursor_y)` in the remote peer's local display space plus authoritative `clamped_edge`.
  - `detect_clamped_edge` inspects all active displays and suppresses false clamped edges across internal horizontal/vertical monitor seams.
  - `peer_desktop_bounds` spans all remote displays (including negative secondary monitor coordinates), and `TopologyEngine::rebuild_from_config` rebases and clamps `remote_cursor` live whenever a display is plugged, unplugged, scaled, or rotated.
  - Shorthand `top` / `bottom` neighbors anchor to `primary_local` so unequal-height side monitors do not displace vertical switching on the primary screen.
- **Off-Hot-Path Display Watcher**:
  - `PlatformAdapter::displays()` queries geometry only (zero TCC screen-capture/accessibility IPC on macOS, zero `GetSystemPowerStatus` on Windows).
  - [`crates/lanx-core/src/engine.rs`](../crates/lanx-core/src/engine.rs) polls `displays()` in the background (`1 s` desktop, `2 s` Android) using a full geometry fingerprint `(index, x, y, width, height, logical_width, logical_height, scale_factor_milli, is_primary)` and broadcasts `msg_type::DEVICE_INFO` on change.

---

## 2. KVM Hot-Path Smoothness, Wi-Fi 6 QoS & Entry-Burst Prevention

- **Zero-Block Hot-Path Rule**:
  - `KvmBridge::run_loop` processes 125–1000 Hz `KvmFrame` traffic and must **never** `.await` subprocess-spawning calls (`platform.device_info()`).
  - `MeshEvent::PeerUpdated` (from RTT pings) is a no-op in `KvmBridge::run_loop`.
- **First-Frame Screen-Entry Burst Fix** ([`crates/lanx-kvm/src/lib.rs`](../crates/lanx-kvm/src/lib.rs)):
  - Edge-triggered transitions seed `last_mouse_mono_us` with the crossing event's timestamp (`crossing_mono_us`), preserving true inter-frame `dt` across screen edges instead of collapsing to a tiny fallback interval that saturates acceleration curves.
  - Unknown-`dt` fallbacks (hotkey switches / cold start) use a conservative `16_000 µs` (`16 ms`).
- **Wi-Fi 6 DTIM/TWT Micro-Sleep Mitigation**:
  - UDP sockets set DSCP EF (`IP_TOS = 0xB8`, WMM Voice `AC_VO`); on macOS, both UDP and Control TCP sockets also set Darwin `SO_NET_SERVICE_TYPE = NET_SERVICE_TYPE_VO` (`0x1116 = 4`).
  - `EnterScreen` uses Fast-Path UDP when `kvm.udp_fastpath = true` (staying in order on the same WMM-VO queue as `MouseMoveRel` with automatic TCP fallback), while `LeaveScreen` / `KeyEvent` / `MouseButton` / `ResetAllInputs` stay on reliable TCP.
  - Active inbound KVM sessions emit tiny non-refreshing keep-awake UDP pulses (`KVM_FLAG_KEEPAWAKE_PULSE`: `10 ms` active, `50 ms` warm standby on macOS for `2..60 s`), and the sender emits a `40 ms`-throttled UDP pre-wake pulse when the cursor approaches a remote neighbor within `180 px`.
- **macOS 125 Hz Hot-Path Optimization** ([`crates/lanx-pal/src/macos.rs`](../crates/lanx-pal/src/macos.rs)):
  - Caches display bounds (`cached_displays`) outside `MouseMoveRel`, and reuses a thread-local `CGEventSource` with `CGEventSourceSetLocalEventsSuppressionInterval(src, 0.0)`.

---

## 3. Android Zero-APK KVM (`/dev/uhid`, Rotation & Pointer Sync)

Implemented in [`crates/lanx-pal/src/android.rs`](../crates/lanx-pal/src/android.rs):

- **Kernel `/dev/uhid` Composite HID**: Under `uid=2000 (shell)` (which belongs to group `uhid`), `lanx` registers a virtual Keyboard + Consumer Control + Mouse HID device directly in Linux `/dev/uhid` for native sub-millisecond pointer rendering.
- **Dynamic Portrait ↔ Landscape Detection**: `wm size` returns static portrait dimensions; instead, `lanx` parses `dumpsys window displays` (`mDisplayId=0` `cur=WxH`, DPI, `mCurrentRotation`).
- **Landscape Pointer Affine Transform**: Android `InputDispatcher`'s `TouchStatesByDisplay` prints `hoveringPointers` / `touchingPointers` coordinates in **unrotated natural panel space**. `parse_dumpsys_input_pointer` extracts the live display-0 raw-to-logical affine transform (in priority order: `DisplayViewport[id=0]` → `Display: 0` before `Windows:` → `Viewport INTERNAL` `orientation=0..3` → identity), transforms raw coordinates to logical rotated space, and updates `CursorTracker` bounds before applying ground truth.
- **AOSP `PointerVelocityControl` Synchronization**: Because `/dev/uhid` relative mice cannot teleport Android's cursor on `EnterScreen` and Android applies `PointerVelocityControl` (`scale=1.0, lowThreshold=500, highThreshold=3000, acceleration=3.0`), `CursorTracker::move_rel_with_accel` mirrors AOSP's velocity curve and runs non-blocking background `dumpsys input` ground-truth syncs on `EnterScreen` and every ~`180 ms` during motion, compensating mid-flight displacement.

---

## 4. Windows Remote Cursor Hide, Tray & Management Plane

- **Edge-Anchored Cursor Hide** ([`crates/lanx-pal/src/windows.rs`](../crates/lanx-pal/src/windows.rs)): Anchors capture at the cursor's actual virtual-desktop coordinates (`GetCursorPos`) and places a `1×1` layered hider window (`WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED`, `LWA_ALPHA = 1`, `hCursor = NULL`) owned by `lanx-win-kvm-capture`. Returning to Windows immediately releases `ClipCursor(NULL)`, hides the window, and nudges `SetCursorPos`.
- **Monochrome Focus Tray** ([`crates/lanx-core/src/win_tray.rs`](../crates/lanx-core/src/win_tray.rs)): Pure-Rust 4×4 supersampled `HICON` generator for Windows / Apple / Android focus silhouettes adapting to light/dark taskbar theme (`WM_SETTINGCHANGE`), resilient to `explorer.exe` restart (`TaskbarCreated`) and early-boot logon races (`SetTimer` retry).
- **Management Plane & Console** ([`crates/lanx-core/src/engine/management.rs`](../crates/lanx-core/src/engine/management.rs), [`crates/lanx-ui/assets/`](../crates/lanx-ui/assets/)):
  - Per-peer policies (`enabled`, `kvm_enabled`, `clipboard_enabled`, `keep_awake_enabled`, audio controls), `known_peers.json` offline memory, bidirectional topology sync over `AGENT_PATCH_CONFIG`, incremental WinFsp reconciler, Windows `HKCU\...\Run\LanxTray` autostart control, and Wireless ADB mDNS/pair/wake assistant.

---

## 5. Cross-Device Activity Keep-Awake (Windows → macOS AC-Only)

Implemented in [`crates/lanx-core/src/engine/power.rs`](../crates/lanx-core/src/engine/power.rs):
- Negotiated via `cap::POWER_KEEP_AWAKE` (`"power.keep_awake"`), unidirectional by default (`broadcast_activity = true` on Windows, `accept_remote_keep_awake = true` on macOS, `only_on_ac_power = true`).
- **Windows**: reads real session idle via `GetLastInputInfo` + `GetTickCount().wrapping_sub(dwTime)`.
- **macOS**: zero-subprocess `IOKit.framework` `IOPSCopyPowerSourcesInfo` + `IOPSGetProvidingPowerSourceType` (fail-closed AC power check) and `IOPMAssertionDeclareUserActivity(kIOPMUserActiveLocal)` (resets display sleep, system sleep, screensaver, and screen-lock timers while waking already-dimmed displays; requires no TCC permission).
- Automatically releases the assertion within `1 s` when unplugged from AC power, on peer disconnect, on config disable, or on daemon shutdown.
