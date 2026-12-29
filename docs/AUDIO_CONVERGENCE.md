# Multi-Device Audio Convergence ("Single Headset for All Devices")

`LANX` streams low-latency system audio from macOS and Android peers directly into a pure-Rust Windows WASAPI mixer so you can listen to all your devices through a single headset — with **zero third-party virtual audio drivers**, **zero companion Android APKs**, and **atomic remote speaker auto-mute on disconnect**.

---

## 1. Protocol & Transport

Audio reuses the existing port `52690` `ChaCha20-Poly1305` encrypted Fast-Path UDP session and Control TCP capability negotiation so older peers remain wire-compatible:

- **Capability Negotiation** ([`crates/lanx-proto/src/caps.rs`](../crates/lanx-proto/src/caps.rs)): `cap::AUDIO_STREAM = "audio.stream"` (`v1`) advertises `capture` and `playback` booleans.
- **Fast-Path UDP Framing** ([`crates/lanx-proto/src/wire.rs`](../crates/lanx-proto/src/wire.rs), [`crates/lanx-net/src/fastpath.rs`](../crates/lanx-net/src/fastpath.rs), [`crates/lanx-net/src/manager.rs`](../crates/lanx-net/src/manager.rs)):
  - `UdpPktKind::FastPathAudio = 0x20` shares `FastPathSession` AEAD keys and replay protection without TCP head-of-line blocking (drops cleanly under congestion so audio never stalls KVM input).
  - Compact 16-byte big-endian `AudioFrame` header + `960`-byte `48 kHz / 16-bit LE / stereo` PCM payload (`5 ms` per datagram, ~`1004` bytes encrypted — well below LAN MTU, zero fragmentation, ~`1.54 Mbps` peak per active stream).
- **Control-Plane Lease RPC**: `audio.control` (`Start` / `Renew` / `Stop`) coordinates capture leases (`15 s` TTL, renewed every `5 s`), remote speaker mute policy, and disconnect mute policy.
- **Configuration** ([`crates/lanx-proto/src/config.rs`](../crates/lanx-proto/src/config.rs)):
  - `[audio]`: `enabled`, `master_volume` (`0..=150`), `master_muted`, `target_buffer_ms` (`10..=100`), `follow_kvm_focus`, `unfocused_duck_percent` (`0..=100`), `duck_when_local_focused`.
  - `[peers.<key>]`: `audio_enabled`, `audio_volume`, `audio_muted`, `audio_mute_remote_speaker`, `audio_mute_remote_on_disconnect` (default `true`).

---

## 2. Platform Capture & Playback Engines

### Windows Real-Time Mixer & WASAPI Playback (`lanx-core`)
- [`crates/lanx-core/src/audio/mixer.rs`](../crates/lanx-core/src/audio/mixer.rs): Per-peer ring `JitterBuffer` (default `20 ms` target depth, out-of-order reassembly, `stream_id` reset handling, `2 ms` burst/loss fade ramps, gentle drift trimming), smooth gain ramping (no zipper noise during slider drags or KVM focus ducking), multi-stream soft limiter (`tanh` knee above `0.95`), and live RMS peak / buffer / packet-loss telemetry.
- [`crates/lanx-core/src/audio/win_wasapi.rs`](../crates/lanx-core/src/audio/win_wasapi.rs): Zero-crate minimal COM bindings (`IMMDeviceEnumerator`, `IMMDevice`, `IPropertyStore`, `IAudioClient`, `IAudioRenderClient`) running event-driven shared-mode WASAPI (`EVENTCALLBACK | AUTOCONVERTPCM | SRC_DEFAULT_QUALITY`, `48 kHz` stereo float32) with automatic default-endpoint hot-switching (headset plug/unplug recovery) and on-demand thread lifecycle (0 idle CPU when disabled).

### macOS Native CoreAudio Process Tap (`lanx-pal`)
- [`crates/lanx-pal/src/macos_audio_tap.m`](../crates/lanx-pal/src/macos_audio_tap.m), [`crates/lanx-pal/build.rs`](../crates/lanx-pal/build.rs), [`crates/lanx-pal/src/macos.rs`](../crates/lanx-pal/src/macos.rs):
  - Compiled natively with `/usr/bin/clang -fobjc-arc` only on `target_os = "macos"` (zero extra crates).
  - Uses macOS 14.2+ `CATapDescription` (`initStereoGlobalTapButExcludeProcesses` excluding `lanx`'s own PID) + `AudioHardwareCreateProcessTap` + private aggregate device + lock-free ring buffer + resampler to `48 kHz` stereo `S16LE`.
  - Embeds `NSAudioCaptureUsageDescription` in `__TEXT,__info_plist` for standalone Mach-O binaries; supports live `CATapMutedWhenTapped` / `CATapUnmuted` toggling with zero virtual audio drivers.

### Android 11–16 Native `app_process64` Capture (`lanx-pal`)
- [`scripts/build_android_audio_dex.py`](../scripts/build_android_audio_dex.py) & [`crates/lanx-pal/assets/lanx_audio_capture.dex`](../crates/lanx-pal/assets/lanx_audio_capture.dex):
  - Deterministic, self-contained pure-Python DEX v035 assembler (`3,636` bytes, zero JDK/Android SDK required) defining `LanxFakeContext` (`com.android.shell` + `AttributionSource` + `DEVICE_ID_DEFAULT` for Android 14–16) and `LanxAudioCapture` (`AudioAttributes.Builder.setInternalCapturePreset(REMOTE_SUBMIX = 8)` + `AudioRecord.Builder` at `48 kHz` stereo `PCM_16BIT`, `LANX_AUDIO_READY` stderr handshake, raw binary `960`-byte PCM on stdout).
- [`crates/lanx-pal/src/android.rs`](../crates/lanx-pal/src/android.rs): Embeds the DEX via `include_bytes!`, caches it to `/data/local/tmp/lanx-audio-capture.dex` with BLAKE3 verification, spawns `/system/bin/app_process64`, forwards PCM non-blockingly, and terminates the child immediately on stop/drop.

---

## 3. Silence Suppression, Lease Watchdog & Atomic Disconnect Auto-Mute

Implemented in [`crates/lanx-core/src/audio/service.rs`](../crates/lanx-core/src/audio/service.rs):

- **Silence Suppression**: Stops sending UDP PCM frames after ~`250 ms` of silence (`0 Kbps` idle bandwidth, periodic `AUDIO_FLAG_SILENCE_KEEPALIVE` heartbeat) and resumes immediately on sound.
- **Lease Watchdog**: Remote capture automatically stops if the receiver misses lease renewals for `15 s` or disconnects.
- **Atomic Auto-Mute on Disconnect (`audio_mute_remote_on_disconnect`, default `true`)**: On `PeerDisconnected`, lease expiry, receiver shutdown, or peer disable (`!policy.enabled`), the remote peer **synchronously mutes its system output BEFORE releasing the audio capture tap** so audio never leaks out of laptop/tablet speakers on disconnect:
  - **macOS**: CoreAudio `kAudioDevicePropertyMute = 1` (with `VirtualMainVolume = 0.0` and `osascript` fallback).
  - **Android**: `/system/bin/cmd media_session volume --stream 3 --set 0` (bounded timeout) executed before killing `app_process64`.
- Intentionally toggling audio off while connected (`mute_system_now = false`) releases the tap normally without force-muting remote speakers.

---

## 4. Management API & Controls

- **REST Endpoints** ([`crates/lanx-api/src/rest.rs`](../crates/lanx-api/src/rest.rs)): `GET /api/v1/manage/audio`, `POST /api/v1/manage/audio/config`, `POST /api/v1/manage/audio/peer` (under session-token/CSRF guard).
- **Web Console**: Audio Mixer tab with master controls, KVM focus-follow ducking, per-device toggles/volume (`0–150%`), live segmented VU meters, buffer/loss/RTT telemetry, and disconnect auto-mute switches.
- **Windows Tray**: Quick submenu for master enable/mute, follow-KVM-focus, and per-device toggles.
