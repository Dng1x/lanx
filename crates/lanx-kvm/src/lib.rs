//! 2D screen topology, sensitivity curves, cross-OS hotkey remapper, held-key safety,
//! independent OS watchdog, and input telemetry ring.

pub mod curves;
pub mod held_state;
pub mod remap;
pub mod telemetry;
pub mod topology;
pub mod watchdog;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::broadcast;

use lanx_proto::hid::{self, KeyChord, ModifierMask, HID_PAGE_KEYBOARD};
use lanx_proto::kvm_capture::{now_mono_us, AtomicKvmGate, CapturedInputEvent, PanicReason};
use lanx_proto::rpc::{
    CaptureTelemetry, DisplayInfo, InputInjectOp, InputInjectStep, InputTelemetryRecord,
    RemoteInjectTelemetry, TailInputEventsRequest, TailInputEventsResponse, TelemetryEventKind,
    TransformTelemetry,
};
use lanx_proto::wire::{KvmFrame, KvmOp, ResetReason, ScreenEdge, ScrollUnit, KVM_FLAG_WANT_TELEMETRY_ACK};
use lanx_proto::{KvmBackend, LanxConfig, LanxError, NodeId, PlatformKind, TraceId};

pub use curves::{curve_mode_str, CurveProcessor, MouseCurveOutput, ScrollCurveOutput};
pub use held_state::{modifier_bit_for_hid, HeldInputState, RemappedHeldKey};
pub use remap::{HotkeyRemapper, RemapOutcome};
pub use telemetry::{compute_summary, TelemetryRingBuffer, DEFAULT_TELEMETRY_CAPACITY};
pub use topology::{
    compute_norm_edge_pos, entry_pixel_coords, entry_pixel_coords_for_dimensions, opposite_edge,
    resolved_screen_from_rect, EdgeTransition, ResolvedScreen, ScreenOwner, TopologyEngine,
    TopologyPeer, DEFAULT_PANIC_COOLDOWN_US,
};
pub use watchdog::{KvmWatchdog, DEFAULT_WATCHDOG_POLL_MS, DEFAULT_WATCHDOG_TIMEOUT_MS};

const PREWAKE_MARGIN_PX: i32 = 180;
const PREWAKE_INTERVAL_US: u64 = 40_000;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn clamp_i16(v: i32) -> i16 {
    v.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

fn decode_clamped_edge(code: u8) -> Option<String> {
    match code {
        1 => Some("left".to_string()),
        2 => Some("right".to_string()),
        3 => Some("top".to_string()),
        4 => Some("bottom".to_string()),
        _ => None,
    }
}

/// Metadata identifying an active or known remote KVM peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTargetInfo {
    pub node_id: NodeId,
    pub device_name: String,
    pub platform: PlatformKind,
}

/// Outgoing action emitted by `KvmEngine` for `lanx-core::kvm_bridge` to execute.
#[derive(Clone, Debug, PartialEq)]
pub enum KvmAction {
    SendFrame {
        target: NodeId,
        frame: KvmFrame,
        prefer_udp: bool,
    },
    SwitchFocus {
        previous: String,
        active: String,
    },
    SetCursorCaptured(bool),
    WarpLocalCursor {
        x: i32,
        y: i32,
    },
    PanicReleased {
        reason: PanicReason,
        previous_target: Option<NodeId>,
    },
}

/// Full Phase 2 KVM engine combining 2D screen topology, sensitivity curves, cross-OS
/// hotkey remapping, held-key release safety, lock-free `AtomicKvmGate`, and telemetry correlation.
pub struct KvmEngine {
    gate: Arc<AtomicKvmGate>,
    active_target: RwLock<String>,
    active_peer: RwLock<Option<PeerTargetInfo>>,
    known_peers: RwLock<HashMap<NodeId, PeerTargetInfo>>,
    config: RwLock<LanxConfig>,
    panic_chord: RwLock<KeyChord>,
    curves: Mutex<CurveProcessor>,
    remapper: RwLock<HotkeyRemapper>,
    topology: Mutex<TopologyEngine>,
    held_state: Mutex<HeldInputState>,
    telemetry: TelemetryRingBuffer,
    pending_trace_sent_us: Mutex<HashMap<u32, u64>>,
    last_mouse_mono_us: Mutex<Option<u64>>,
    last_prewake_us: Mutex<HashMap<NodeId, u64>>,
    last_move_trace_id: AtomicU32,
    next_trace_id: AtomicU32,
    virtual_cursor: Mutex<(i32, i32)>,
}

impl KvmEngine {
    pub fn new(config: LanxConfig) -> Self {
        Self::with_gate(config, Arc::new(AtomicKvmGate::new()))
    }

    /// Constructs a `KvmEngine` sharing a caller-supplied `Arc<AtomicKvmGate>`.
    pub fn with_gate(config: LanxConfig, gate: Arc<AtomicKvmGate>) -> Self {
        let remapper = HotkeyRemapper::from_config(&config);
        let topology = TopologyEngine::new(&config);
        let panic_chord = hid::parse_chord(&config.kvm.panic_hotkey)
            .unwrap_or_else(|_| hid::parse_chord("Ctrl+Alt+Shift+Escape").expect("default panic chord"));
        Self {
            gate,
            active_target: RwLock::new("self".to_string()),
            active_peer: RwLock::new(None),
            known_peers: RwLock::new(HashMap::new()),
            config: RwLock::new(config),
            panic_chord: RwLock::new(panic_chord),
            curves: Mutex::new(CurveProcessor::new()),
            remapper: RwLock::new(remapper),
            topology: Mutex::new(topology),
            held_state: Mutex::new(HeldInputState::new()),
            telemetry: TelemetryRingBuffer::new(DEFAULT_TELEMETRY_CAPACITY),
            pending_trace_sent_us: Mutex::new(HashMap::new()),
            last_mouse_mono_us: Mutex::new(None),
            last_prewake_us: Mutex::new(HashMap::new()),
            last_move_trace_id: AtomicU32::new(0),
            next_trace_id: AtomicU32::new(1),
            virtual_cursor: Mutex::new((500, 500)),
        }
    }

    /// Allocates the next non-zero `TraceId`.
    pub fn next_trace_id(&self) -> TraceId {
        let mut id = self.next_trace_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = self.next_trace_id.fetch_add(1, Ordering::Relaxed);
        }
        TraceId::new(id)
    }

    /// Updates local node identity used for resolving `ScreenRect.device` selectors.
    pub fn set_local_identity(&self, node_id: NodeId, device_name: String) {
        self.topology
            .lock()
            .expect("kvm topology lock")
            .set_local_identity(node_id, device_name);
    }

    /// Sets the coordinate space used on the next local display topology rebuild.
    pub fn set_local_platform(&self, platform: PlatformKind) {
        self.topology
            .lock()
            .expect("kvm topology lock")
            .set_local_platform(platform);
    }

    /// Enables or disables automatic horizontal fallback layout for unconfigured peers.
    pub fn set_auto_layout(&self, enabled: bool) {
        let cfg = self.config.read().expect("kvm config lock").clone();
        let mut topo = self.topology.lock().expect("kvm topology lock");
        topo.set_auto_layout(enabled);
        topo.rebuild_from_config(&cfg);
    }

    /// Synchronizes local display geometry and connected peer metadata into the 2D topology engine.
    pub fn update_topology_peers(&self, local_displays: &[DisplayInfo], peers: &[TopologyPeer]) {
        let mut known = self.known_peers.write().expect("kvm known_peers lock");
        known.clear();
        for p in peers {
            known.insert(
                p.node_id,
                PeerTargetInfo {
                    node_id: p.node_id,
                    device_name: p.device_name.clone(),
                    platform: p.platform.clone(),
                },
            );
        }
        let cfg = self.config.read().expect("kvm config lock").clone();
        self.topology
            .lock()
            .expect("kvm topology lock")
            .sync_peers(&cfg, local_displays, peers);
    }

    /// Returns a snapshot of currently resolved topology screen rectangles.
    pub fn resolved_screens(&self) -> Vec<ResolvedScreen> {
        self.topology
            .lock()
            .expect("kvm topology lock")
            .screens()
            .to_vec()
    }

    /// Returns a snapshot of currently active remote peer metadata, if any.
    pub fn active_peer(&self) -> Option<PeerTargetInfo> {
        self.active_peer.read().expect("kvm active_peer lock").clone()
    }

    /// Correlates a received `KvmOp::TelemetryAck` with the recorded telemetry entry.
    pub fn apply_telemetry_ack(
        &self,
        trace_id: TraceId,
        rtt_est_us: u64,
        cursor_after: [i32; 2],
        clamped_edge: Option<String>,
        ok: bool,
    ) -> bool {
        self.telemetry
            .apply_ack(trace_id, rtt_est_us, cursor_after, clamped_edge, ok)
    }

    /// Correlates an inbound wire `KvmOp::TelemetryAck` from `from`, computing RTT/one-way latency
    /// and updating the topology engine's tracked remote cursor position.
    pub fn handle_telemetry_ack(
        &self,
        from: NodeId,
        op: &KvmOp,
        _received_mono_us: u64,
    ) -> bool {
        let KvmOp::TelemetryAck {
            orig_trace_id,
            handle_delay_us,
            cursor_x,
            cursor_y,
            clamped_edge,
            ok,
        } = *op
        else {
            return false;
        };

        let now_us = now_mono_us();
        let rtt_est_us = {
            let mut pending = self
                .pending_trace_sent_us
                .lock()
                .expect("pending_trace_sent_us lock");
            pending
                .remove(&orig_trace_id)
                .map(|sent_us| now_us.saturating_sub(sent_us).max(u64::from(handle_delay_us)))
                .unwrap_or_else(|| u64::from(handle_delay_us))
        };

        let clamped_screen_edge = match clamped_edge {
            1 => Some(ScreenEdge::Left),
            2 => Some(ScreenEdge::Right),
            3 => Some(ScreenEdge::Top),
            4 => Some(ScreenEdge::Bottom),
            _ => None,
        };
        if ok
            && orig_trace_id != 0
            && (clamped_screen_edge.is_some()
                || orig_trace_id == self.last_move_trace_id.load(Ordering::Acquire))
        {
            self.topology.lock().expect("kvm topology lock").sync_remote_cursor(
                from,
                cursor_x,
                cursor_y,
                clamped_screen_edge,
            );
        }

        self.telemetry.apply_ack(
            TraceId::new(orig_trace_id),
            rtt_est_us,
            [cursor_x, cursor_y],
            decode_clamped_edge(clamped_edge),
            ok,
        )
    }

    /// Returns a reference to the underlying bounded telemetry ring buffer.
    pub fn telemetry_ring(&self) -> &TelemetryRingBuffer {
        &self.telemetry
    }

    /// Programmatically switches KVM focus to `target` (`None` = `"self"`), cleanly draining
    /// held inputs and emitting `LeaveScreen` / `EnterScreen` frames and cursor capture toggles.
    /// Returns no actions if the requested peer is no longer eligible for KVM.
    pub fn switch_focus_to(
        &self,
        source_device: NodeId,
        target: Option<PeerTargetInfo>,
        edge: ScreenEdge,
        entry_norm_pos: u16,
    ) -> Vec<KvmAction> {
        let known = self.known_peers.read().expect("kvm known_peers lock");
        if target
            .as_ref()
            .is_some_and(|p| !known.contains_key(&p.node_id))
        {
            return Vec::new();
        }
        let entry_edge = if edge == ScreenEdge::Hotkey {
            ScreenEdge::Hotkey
        } else {
            opposite_edge(edge)
        };
        let entry_pixel = {
            let mut topo = self.topology.lock().expect("kvm topology lock");
            let owner = match &target {
                Some(p) => ScreenOwner::Remote(p.node_id),
                None => ScreenOwner::Local,
            };
            topo.set_active_screen(owner, entry_edge, entry_norm_pos)
        };
        self.switch_focus_internal(
            source_device,
            target,
            edge,
            entry_edge,
            entry_norm_pos,
            0,
            entry_pixel,
            None,
        )
    }

    /// Handles a peer disconnect event: if `peer_id` was the active KVM target, immediately
    /// releases `AtomicKvmGate` with `PanicReason::PeerDisconnected`, drains all held keys/buttons
    /// into synthetic release ops + `ResetAllInputs`, and restores local focus.
    pub fn handle_peer_disconnected(
        &self,
        source_device: NodeId,
        peer_id: NodeId,
    ) -> Vec<KvmAction> {
        {
            self.known_peers
                .write()
                .expect("kvm known_peers lock")
                .remove(&peer_id);
        }
        self.curves
            .lock()
            .expect("kvm curves lock")
            .reset_target(peer_id);
        self.last_prewake_us
            .lock()
            .expect("kvm prewake lock")
            .remove(&peer_id);

        let was_active = {
            let guard = self.active_peer.read().expect("kvm active_peer lock");
            guard.as_ref().map(|p| p.node_id) == Some(peer_id)
        };
        if !was_active {
            return Vec::new();
        }

        // Immediately flip lock-free gate back to Local.
        self.gate.release_local(PanicReason::PeerDisconnected);

        let previous = {
            *self.active_peer.write().expect("kvm active_peer lock") = None;
            *self
                .last_mouse_mono_us
                .lock()
                .expect("last_mouse_mono_us lock") = None;
            let mut t = self.active_target.write().expect("kvm target lock");
            std::mem::replace(&mut *t, "self".to_string())
        };
        {
            let mut topo = self.topology.lock().expect("kvm topology lock");
            let _ = topo.set_active_screen(ScreenOwner::Local, ScreenEdge::Hotkey, 32768);
        }

        let mut actions = Vec::new();
        let release_ops = self
            .held_state
            .lock()
            .expect("kvm held_state lock")
            .drain_release_ops(ResetReason::Watchdog);
        let mono32 = (now_mono_us() & 0xFFFF_FFFF) as u32;
        for op in release_ops {
            actions.push(KvmAction::SendFrame {
                target: peer_id,
                frame: KvmFrame::new(0, mono32, op),
                prefer_udp: false,
            });
        }
        actions.push(KvmAction::SetCursorCaptured(false));
        actions.push(KvmAction::PanicReleased {
            reason: PanicReason::PeerDisconnected,
            previous_target: Some(peer_id),
        });
        actions.push(KvmAction::SwitchFocus {
            previous,
            active: "self".to_string(),
        });

        self.record_control_telemetry(
            source_device,
            peer_id,
            TelemetryEventKind::Panic,
        );
        actions
    }

    /// Handles a panic release (`HardwareChord`, `WatchdogTimeout`, etc.): immediately releases
    /// `AtomicKvmGate`, arms the 2000 ms topology panic cooldown, drains all held keys/buttons
    /// into synthetic release ops + `ResetAllInputs`, and restores local focus.
    pub fn handle_panic(
        &self,
        source_device: NodeId,
        reason: PanicReason,
        mono_us: u64,
    ) -> Vec<KvmAction> {
        self.gate.release_local(reason);

        let prev_peer = self.active_peer.write().expect("kvm active_peer lock").take();
        *self
            .last_mouse_mono_us
            .lock()
            .expect("last_mouse_mono_us lock") = None;
        let previous = {
            let mut t = self.active_target.write().expect("kvm target lock");
            std::mem::replace(&mut *t, "self".to_string())
        };
        {
            let mut topo = self.topology.lock().expect("kvm topology lock");
            topo.set_panic_cooldown(mono_us.saturating_add(DEFAULT_PANIC_COOLDOWN_US));
            let _ = topo.set_active_screen(ScreenOwner::Local, ScreenEdge::Hotkey, 32768);
        }

        let reset_reason = match reason {
            PanicReason::HardwareChord => ResetReason::PanicKey,
            PanicReason::WatchdogTimeout | PanicReason::PeerDisconnected => ResetReason::Watchdog,
            PanicReason::ExplicitRelease | PanicReason::None => ResetReason::FocusSwitch,
        };
        let release_ops = self
            .held_state
            .lock()
            .expect("kvm held_state lock")
            .drain_release_ops(reset_reason);

        let mut actions = Vec::new();
        let mono32 = (mono_us & 0xFFFF_FFFF) as u32;
        if let Some(peer) = &prev_peer {
            self.curves
                .lock()
                .expect("kvm curves lock")
                .reset_target(peer.node_id);
            for op in release_ops {
                actions.push(KvmAction::SendFrame {
                    target: peer.node_id,
                    frame: KvmFrame::new(0, mono32, op),
                    prefer_udp: false,
                });
            }
        }

        actions.push(KvmAction::SetCursorCaptured(false));
        actions.push(KvmAction::PanicReleased {
            reason,
            previous_target: prev_peer.as_ref().map(|p| p.node_id),
        });
        if previous != "self" {
            actions.push(KvmAction::SwitchFocus {
                previous,
                active: "self".to_string(),
            });
        }

        self.record_control_telemetry(
            source_device,
            prev_peer.map(|p| p.node_id).unwrap_or(source_device),
            TelemetryEventKind::Panic,
        );
        actions
    }

    /// Processes a single captured local OS input event through the panic check, 2D topology
    /// edge-switching engine, sensitivity curves, cross-OS hotkey remapper, and held-state tracker.
    pub fn process_captured_event(
        &self,
        source_device: NodeId,
        event: CapturedInputEvent,
    ) -> Vec<KvmAction> {
        match event {
            CapturedInputEvent::PanicTriggered { reason, mono_us } => {
                self.handle_panic(source_device, reason, mono_us)
            }
            CapturedInputEvent::Key {
                usage_page,
                usage_id,
                pressed,
                modifiers,
                mono_us,
            } => {
                // Belt-and-suspenders panic chord evaluation alongside the real-time hook thread.
                if pressed
                    && self
                        .panic_chord
                        .read()
                        .expect("panic chord lock")
                        .matches_event(usage_page, usage_id, modifiers)
                {
                    return self.handle_panic(source_device, PanicReason::HardwareChord, mono_us);
                }

                let Some(peer) = self.active_peer() else {
                    return Vec::new();
                };

                let cfg = self.config.read().expect("kvm config lock").clone();
                let (_, hotkey_profile) = cfg.resolve_target_profile(
                    &peer.node_id.to_string(),
                    &peer.device_name,
                    peer.platform.as_str(),
                );
                let redact_text_keys = cfg.kvm.telemetry_redact_text_keys;

                if pressed {
                    let remap_out = {
                        let remapper = self.remapper.read().expect("kvm remapper lock");
                        remapper.remap(
                            usage_page,
                            usage_id,
                            modifiers,
                            peer.node_id,
                            &peer.device_name,
                            &peer.platform,
                            hotkey_profile.as_deref(),
                        )
                    };

                    {
                        let mut held = self.held_state.lock().expect("kvm held_state lock");
                        held.record_key_down(
                            usage_page,
                            usage_id,
                            remap_out.hid_page_out,
                            remap_out.hid_usage_out,
                            remap_out.mods_out,
                        );
                    }

                    let tid = self.next_trace_id();
                    self.record_pending_trace(tid.raw());

                    let frame = KvmFrame::new(
                        tid.raw(),
                        (mono_us & 0xFFFF_FFFF) as u32,
                        KvmOp::KeyEvent {
                            hid_page: remap_out.hid_page_out,
                            hid_usage: remap_out.hid_usage_out,
                            down: true,
                            mods: remap_out.mods_out.bits(),
                        },
                    )
                    .with_flags(KVM_FLAG_WANT_TELEMETRY_ACK);

                    let redact = redact_text_keys
                        && hid::is_plain_text_key(usage_page, usage_id, modifiers);
                    let orig_chord = KeyChord {
                        modifiers,
                        hid_page: usage_page,
                        hid_usage: usage_id,
                    };
                    self.telemetry.push(InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device: peer.node_id,
                        synthetic: false,
                        kind: TelemetryEventKind::Key,
                        capture: CaptureTelemetry {
                            hid_page: Some(usage_page),
                            hid_usage: Some(if redact { 0 } else { usage_id }),
                            key_name: Some(if redact {
                                "<redacted>".to_string()
                            } else {
                                hid::format_chord(&orig_chord)
                            }),
                            mods_raw: modifiers.bits(),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            hid_usage_out: Some(if redact { 0 } else { remap_out.hid_usage_out }),
                            mods_out: Some(remap_out.mods_out.bits()),
                            key_name_out: Some(if redact {
                                "<redacted>".to_string()
                            } else {
                                remap_out.key_name_out
                            }),
                            matched_hotkey_rule: remap_out.matched_rule_id,
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry::default(),
                    });

                    vec![KvmAction::SendFrame {
                        target: peer.node_id,
                        frame,
                        prefer_udp: false,
                    }]
                } else {
                    let released = self
                        .held_state
                        .lock()
                        .expect("kvm held_state lock")
                        .record_key_up(usage_page, usage_id, modifiers);
                    let (out_page, out_usage, out_mods) = match released {
                        Some(entry) => (entry.sent_page, entry.sent_usage, entry.sent_mods),
                        None => (usage_page, usage_id, modifiers),
                    };

                    let frame = KvmFrame::new(
                        0,
                        (mono_us & 0xFFFF_FFFF) as u32,
                        KvmOp::KeyEvent {
                            hid_page: out_page,
                            hid_usage: out_usage,
                            down: false,
                            mods: out_mods.bits(),
                        },
                    );
                    vec![KvmAction::SendFrame {
                        target: peer.node_id,
                        frame,
                        prefer_udp: false,
                    }]
                }
            }
            CapturedInputEvent::MouseMoveRel {
                dx,
                dy,
                abs_x,
                abs_y,
                mono_us,
            } => {
                if let Some(peer) = self.active_peer() {
                    let dt_us = {
                        let mut last = self
                            .last_mouse_mono_us
                            .lock()
                            .expect("last_mouse_mono_us lock");
                        let dt = match *last {
                            Some(prev) if mono_us > prev => (mono_us - prev).clamp(100, 100_000),
                            _ => 16_000,
                        };
                        *last = Some(mono_us);
                        dt
                    };

                    let cfg = self.config.read().expect("kvm config lock").clone();
                    let (profile, _) = cfg.resolve_target_profile(
                        &peer.node_id.to_string(),
                        &peer.device_name,
                        peer.platform.as_str(),
                    );
                    let curve_out = {
                        let mut curves = self.curves.lock().expect("kvm curves lock");
                        curves.process_mouse_move(peer.node_id, &profile, dx, dy, dt_us)
                    };

                    // Check if remote cursor hits a boundary returning to Local or another peer.
                    let transition = self
                        .topology
                        .lock()
                        .expect("kvm topology lock")
                        .advance_remote_cursor(curve_out.dx_out, curve_out.dy_out, mono_us);
                    if let Some(trans) = transition {
                        return self.switch_on_edge(source_device, trans, mono_us);
                    }

                    let tid = self.next_trace_id();
                    self.record_pending_trace(tid.raw());
                    self.last_move_trace_id.store(tid.raw(), Ordering::Release);

                    let rem_x_q7 = (curve_out.rem_x * 127.0).round().clamp(-127.0, 127.0) as i8;
                    let rem_y_q7 = (curve_out.rem_y * 127.0).round().clamp(-127.0, 127.0) as i8;
                    let frame = KvmFrame::new(
                        tid.raw(),
                        (mono_us & 0xFFFF_FFFF) as u32,
                        KvmOp::MouseMoveRel {
                            dx: clamp_i16(curve_out.dx_out),
                            dy: clamp_i16(curve_out.dy_out),
                            rem_x_q7,
                            rem_y_q7,
                        },
                    )
                    .with_flags(KVM_FLAG_WANT_TELEMETRY_ACK);

                    self.telemetry.push(InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device: peer.node_id,
                        synthetic: false,
                        kind: TelemetryEventKind::MouseMove,
                        capture: CaptureTelemetry {
                            dx_raw: Some(dx),
                            dy_raw: Some(dy),
                            dt_us: Some(dt_us),
                            speed_counts_per_ms: Some(curve_out.speed_counts_per_ms),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            curve_mode: Some(curve_mode_str(curve_out.curve_mode).to_string()),
                            applied_gain: Some(curve_out.applied_gain),
                            dx_out: Some(curve_out.dx_out),
                            dy_out: Some(curve_out.dy_out),
                            rem_x: Some(curve_out.rem_x),
                            rem_y: Some(curve_out.rem_y),
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry::default(),
                    });

                    vec![KvmAction::SendFrame {
                        target: peer.node_id,
                        frame,
                        prefer_udp: cfg.kvm.udp_fastpath,
                    }]
                } else {
                    // Local mode: evaluate 2D topology edge crossing onto a remote peer.
                    let prefer_udp = self.config.read().expect("kvm config lock").kvm.udp_fastpath;
                    let (transition, approaching_peer) = {
                        let mut topology = self.topology.lock().expect("kvm topology lock");
                        let transition = topology.check_local_edge(abs_x, abs_y, dx, dy, mono_us);
                        let approaching_peer = if transition.is_none() && prefer_udp {
                            topology.detect_approaching_neighbor(
                                abs_x, abs_y, dx, dy, PREWAKE_MARGIN_PX,
                            )
                        } else {
                            None
                        };
                        (transition, approaching_peer)
                    };
                    if let Some(trans) = transition {
                        return self.switch_on_edge(source_device, trans, mono_us);
                    }
                    if let Some(peer_id) = approaching_peer {
                        let mut last = self.last_prewake_us.lock().expect("kvm prewake lock");
                        if last.get(&peer_id).map_or(true, |&prev| {
                            mono_us.saturating_sub(prev) >= PREWAKE_INTERVAL_US
                        }) {
                            last.insert(peer_id, mono_us);
                            return vec![KvmAction::SendFrame {
                                target: peer_id,
                                frame: KvmFrame::new(
                                    0,
                                    mono_us as u32,
                                    KvmOp::TelemetryAck {
                                        orig_trace_id: 0,
                                        handle_delay_us: 0,
                                        cursor_x: 0,
                                        cursor_y: 0,
                                        clamped_edge: 0,
                                        ok: true,
                                    },
                                ),
                                prefer_udp: true,
                            }];
                        }
                    }
                    Vec::new()
                }
            }
            CapturedInputEvent::MouseButton {
                button,
                pressed,
                mono_us,
            } => {
                let Some(peer) = self.active_peer() else {
                    return Vec::new();
                };
                let mods = {
                    let mut held = self.held_state.lock().expect("kvm held_state lock");
                    held.record_mouse_button(button, pressed);
                    held.held_modifiers()
                };

                let tid = self.next_trace_id();
                self.record_pending_trace(tid.raw());

                let frame = KvmFrame::new(
                    tid.raw(),
                    (mono_us & 0xFFFF_FFFF) as u32,
                    KvmOp::MouseButton {
                        button,
                        down: pressed,
                        mods: mods.bits(),
                    },
                )
                .with_flags(KVM_FLAG_WANT_TELEMETRY_ACK);

                self.telemetry.push(InputTelemetryRecord {
                    seq: 0,
                    trace_id: tid,
                    timestamp_ms: now_epoch_ms(),
                    source_device,
                    target_device: peer.node_id,
                    synthetic: false,
                    kind: TelemetryEventKind::MouseButton,
                    capture: CaptureTelemetry {
                        mods_raw: mods.bits(),
                        ..Default::default()
                    },
                    transform: TransformTelemetry::default(),
                    remote_inject: RemoteInjectTelemetry::default(),
                });

                vec![KvmAction::SendFrame {
                    target: peer.node_id,
                    frame,
                    prefer_udp: false,
                }]
            }
            CapturedInputEvent::MouseScroll { dx, dy, mono_us } => {
                let Some(peer) = self.active_peer() else {
                    return Vec::new();
                };
                let cfg = self.config.read().expect("kvm config lock").clone();
                let (profile, _) = cfg.resolve_target_profile(
                    &peer.node_id.to_string(),
                    &peer.device_name,
                    peer.platform.as_str(),
                );
                let scroll_out = CurveProcessor::process_scroll(&profile, dx, dy);

                let tid = self.next_trace_id();
                self.record_pending_trace(tid.raw());

                let frame = KvmFrame::new(
                    tid.raw(),
                    (mono_us & 0xFFFF_FFFF) as u32,
                    KvmOp::MouseScroll {
                        dx_q4: clamp_i16(scroll_out.dx_out.saturating_mul(16)),
                        dy_q4: clamp_i16(scroll_out.dy_out.saturating_mul(16)),
                        unit: ScrollUnit::WheelNotch,
                    },
                )
                .with_flags(KVM_FLAG_WANT_TELEMETRY_ACK);

                self.telemetry.push(InputTelemetryRecord {
                    seq: 0,
                    trace_id: tid,
                    timestamp_ms: now_epoch_ms(),
                    source_device,
                    target_device: peer.node_id,
                    synthetic: false,
                    kind: TelemetryEventKind::MouseScroll,
                    capture: CaptureTelemetry {
                        dx_raw: Some(dx),
                        dy_raw: Some(dy),
                        ..Default::default()
                    },
                    transform: TransformTelemetry {
                        applied_gain: Some(scroll_out.applied_gain_y.abs()),
                        dx_out: Some(scroll_out.dx_out),
                        dy_out: Some(scroll_out.dy_out),
                        ..Default::default()
                    },
                    remote_inject: RemoteInjectTelemetry::default(),
                });

                vec![KvmAction::SendFrame {
                    target: peer.node_id,
                    frame,
                    prefer_udp: false,
                }]
            }
        }
    }

    fn switch_on_edge(
        &self,
        source_device: NodeId,
        trans: EdgeTransition,
        mono_us: u64,
    ) -> Vec<KvmAction> {
        // A refresh may have removed the destination since edge detection.
        // Keep membership stable until the new focus and gate are committed.
        let known = self.known_peers.read().expect("kvm known_peers lock");
        let target = match trans.to {
            ScreenOwner::Local => None,
            ScreenOwner::Remote(id) => {
                let Some(peer) = known.get(&id) else {
                    return Vec::new();
                };
                Some(peer.clone())
            }
        };
        self.switch_focus_internal(
            source_device,
            target,
            trans.exit_edge,
            trans.entry_edge,
            trans.entry_norm_pos,
            trans.target_display_idx,
            Some(trans.entry_pixel),
            Some(mono_us),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn switch_focus_internal(
        &self,
        source_device: NodeId,
        target: Option<PeerTargetInfo>,
        exit_edge: ScreenEdge,
        entry_edge: ScreenEdge,
        entry_norm_pos: u16,
        target_display_idx: u8,
        entry_pixel: Option<(i32, i32)>,
        crossing_mono_us: Option<u64>,
    ) -> Vec<KvmAction> {
        let mut actions = Vec::new();
        let mono32 = (now_mono_us() & 0xFFFF_FFFF) as u32;

        let prev_peer = self.active_peer.write().expect("kvm active_peer lock").take();
        let prev_str = self.active_target.read().expect("kvm target lock").clone();

        // 1. Cleanly leave previous remote target if switching away from it.
        if let Some(prev) = &prev_peer {
            let switching_away = target.as_ref().map(|t| t.node_id) != Some(prev.node_id);
            if switching_away {
                let release_ops = self
                    .held_state
                    .lock()
                    .expect("kvm held_state lock")
                    .drain_release_ops(ResetReason::FocusSwitch);
                for op in release_ops {
                    actions.push(KvmAction::SendFrame {
                        target: prev.node_id,
                        frame: KvmFrame::new(0, mono32, op),
                        prefer_udp: false,
                    });
                }
                actions.push(KvmAction::SendFrame {
                    target: prev.node_id,
                    frame: KvmFrame::new(
                        0,
                        mono32,
                        KvmOp::LeaveScreen {
                            edge: exit_edge,
                            pos_norm: entry_norm_pos,
                        },
                    ),
                    prefer_udp: false,
                });
                self.curves
                    .lock()
                    .expect("kvm curves lock")
                    .reset_target(prev.node_id);
            }
        }

        // Seed the first remote frame with the mouse event that crossed the edge.
        *self
            .last_mouse_mono_us
            .lock()
            .expect("last_mouse_mono_us lock") = target.as_ref().and(crossing_mono_us);

        // 2. Enter new target or restore Local control.
        let new_str = match target {
            Some(next_peer) => {
                let next_id = next_peer.node_id;
                let next_s = next_id.to_string();
                *self.active_peer.write().expect("kvm active_peer lock") = Some(next_peer);
                *self.active_target.write().expect("kvm target lock") = next_s.clone();

                self.gate.enter_remote();
                actions.push(KvmAction::SetCursorCaptured(true));
                let prefer_udp = self.config.read().expect("kvm config lock").kvm.udp_fastpath;
                actions.push(KvmAction::SendFrame {
                    target: next_id,
                    frame: KvmFrame::new(
                        0,
                        mono32,
                        KvmOp::EnterScreen {
                            edge: entry_edge,
                            pos_norm: entry_norm_pos,
                            display_idx: target_display_idx,
                            mods: 0,
                        },
                    ),
                    prefer_udp,
                });
                self.record_control_telemetry(
                    source_device,
                    next_id,
                    TelemetryEventKind::ScreenSwitch,
                );
                next_s
            }
            None => {
                *self.active_target.write().expect("kvm target lock") = "self".to_string();

                let reason = if crossing_mono_us.is_some() {
                    PanicReason::None
                } else {
                    PanicReason::ExplicitRelease
                };
                self.gate.release_local(reason);
                actions.push(KvmAction::SetCursorCaptured(false));
                if let Some((wx, wy)) = entry_pixel {
                    if exit_edge != ScreenEdge::Hotkey {
                        actions.push(KvmAction::WarpLocalCursor { x: wx, y: wy });
                    }
                }
                self.record_control_telemetry(
                    source_device,
                    prev_peer.map(|p| p.node_id).unwrap_or(source_device),
                    TelemetryEventKind::ScreenSwitch,
                );
                "self".to_string()
            }
        };

        if prev_str != new_str {
            actions.push(KvmAction::SwitchFocus {
                previous: prev_str,
                active: new_str,
            });
        }
        actions
    }

    fn lookup_peer_info(&self, peer_id: NodeId) -> PeerTargetInfo {
        self.known_peers
            .read()
            .expect("kvm known_peers lock")
            .get(&peer_id)
            .cloned()
            .unwrap_or_else(|| PeerTargetInfo {
                node_id: peer_id,
                device_name: peer_id.to_string(),
                platform: PlatformKind::Other("unknown".to_string()),
            })
    }

    fn record_pending_trace(&self, trace_id: u32) {
        let mut pending = self
            .pending_trace_sent_us
            .lock()
            .expect("pending_trace_sent_us lock");
        if pending.len() >= DEFAULT_TELEMETRY_CAPACITY {
            let now = now_mono_us();
            pending.retain(|_, sent| now.saturating_sub(*sent) < 10_000_000);
            if pending.len() >= DEFAULT_TELEMETRY_CAPACITY {
                pending.clear();
            }
        }
        pending.insert(trace_id, now_mono_us());
    }

    fn record_control_telemetry(
        &self,
        source_device: NodeId,
        target_device: NodeId,
        kind: TelemetryEventKind,
    ) {
        self.telemetry.push(InputTelemetryRecord {
            seq: 0,
            trace_id: self.next_trace_id(),
            timestamp_ms: now_epoch_ms(),
            source_device,
            target_device,
            synthetic: false,
            kind,
            capture: CaptureTelemetry::default(),
            transform: TransformTelemetry::default(),
            remote_inject: RemoteInjectTelemetry {
                ack_received: true,
                rtt_est_us: Some(0),
                one_way_est_us: Some(0),
                cursor_after: None,
                clamped_edge: None,
                ok: true,
            },
        });
    }
}

#[async_trait]
impl KvmBackend for KvmEngine {
    fn active_target(&self) -> String {
        self.active_target.read().expect("kvm target lock").clone()
    }

    fn gate(&self) -> Arc<AtomicKvmGate> {
        Arc::clone(&self.gate)
    }

    async fn set_active_target(&self, target: Option<NodeId>) -> Result<String, LanxError> {
        *self
            .last_mouse_mono_us
            .lock()
            .expect("last_mouse_mono_us lock") = None;
        match target {
            Some(id) => {
                let info = self.lookup_peer_info(id);
                let val = id.to_string();
                *self.active_peer.write().expect("kvm active_peer lock") = Some(info);
                *self.active_target.write().expect("kvm target lock") = val.clone();
                let _ = self.topology.lock().expect("kvm topology lock").set_active_screen(
                    ScreenOwner::Remote(id),
                    ScreenEdge::Hotkey,
                    32768,
                );
                self.gate.enter_remote();
                Ok(val)
            }
            None => {
                *self.active_peer.write().expect("kvm active_peer lock") = None;
                *self.active_target.write().expect("kvm target lock") = "self".to_string();
                let _ = self.topology.lock().expect("kvm topology lock").set_active_screen(
                    ScreenOwner::Local,
                    ScreenEdge::Hotkey,
                    32768,
                );
                self.gate.release_local(PanicReason::ExplicitRelease);
                Ok("self".to_string())
            }
        }
    }

    fn apply_config(&self, config: &LanxConfig) {
        tracing::debug!(
            enabled = config.kvm.enabled,
            panic_hotkey = %config.kvm.panic_hotkey,
            "applying updated KVM config"
        );
        *self.config.write().expect("kvm config lock") = config.clone();
        if let Ok(chord) = hid::parse_chord(&config.kvm.panic_hotkey) {
            *self.panic_chord.write().expect("panic chord lock") = chord;
        }
        *self.remapper.write().expect("kvm remapper lock") = HotkeyRemapper::from_config(config);
        self.curves.lock().expect("kvm curves lock").reset_all();
        self.topology
            .lock()
            .expect("kvm topology lock")
            .rebuild_from_config(config);
    }

    async fn inject_synthetic(
        &self,
        source_device: NodeId,
        target_device: NodeId,
        target_name: &str,
        target_platform: PlatformKind,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError> {
        let cfg = self.config.read().expect("kvm config lock").clone();
        let (profile, hotkey_profile) = cfg.resolve_target_profile(
            &target_device.to_string(),
            target_name,
            target_platform.as_str(),
        );
        let redact_text_keys = cfg.kvm.telemetry_redact_text_keys;

        let mut trace_ids = Vec::with_capacity(steps.len());

        for step in steps {
            let tid = self.next_trace_id();
            trace_ids.push(tid);

            match step.op {
                InputInjectOp::WaitMs => {
                    let ms = step.ms.unwrap_or(0).min(5_000);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    continue;
                }
                InputInjectOp::MoveRel => {
                    let dx_raw = step.dx.unwrap_or(0);
                    let dy_raw = step.dy.unwrap_or(0);
                    let dt_us = 1000u64;
                    let curve_out = {
                        let mut curves = self.curves.lock().expect("kvm curves lock");
                        curves.process_mouse_move(target_device, &profile, dx_raw, dy_raw, dt_us)
                    };
                    let cursor_after = {
                        let mut c = self.virtual_cursor.lock().expect("kvm cursor lock");
                        c.0 += curve_out.dx_out;
                        c.1 += curve_out.dy_out;
                        [c.0, c.1]
                    };

                    let rec = InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device,
                        synthetic: true,
                        kind: TelemetryEventKind::MouseMove,
                        capture: CaptureTelemetry {
                            dx_raw: Some(dx_raw),
                            dy_raw: Some(dy_raw),
                            dt_us: Some(dt_us),
                            speed_counts_per_ms: Some(curve_out.speed_counts_per_ms),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            curve_mode: Some(curve_mode_str(curve_out.curve_mode).to_string()),
                            applied_gain: Some(curve_out.applied_gain),
                            dx_out: Some(curve_out.dx_out),
                            dy_out: Some(curve_out.dy_out),
                            rem_x: Some(curve_out.rem_x),
                            rem_y: Some(curve_out.rem_y),
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(500),
                            one_way_est_us: Some(250),
                            cursor_after: Some(cursor_after),
                            clamped_edge: None,
                            ok: true,
                        },
                    };
                    self.telemetry.push(rec);
                }
                InputInjectOp::MoveAbs => {
                    let x = step.x.unwrap_or(0);
                    let y = step.y.unwrap_or(0);
                    let cursor_after = {
                        let mut c = self.virtual_cursor.lock().expect("kvm cursor lock");
                        c.0 = x;
                        c.1 = y;
                        [c.0, c.1]
                    };
                    let rec = InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device,
                        synthetic: true,
                        kind: TelemetryEventKind::MouseMove,
                        capture: CaptureTelemetry {
                            dx_raw: Some(x),
                            dy_raw: Some(y),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            curve_mode: Some(curve_mode_str(profile.mode).to_string()),
                            applied_gain: Some(1.0),
                            dx_out: Some(x),
                            dy_out: Some(y),
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(500),
                            one_way_est_us: Some(250),
                            cursor_after: Some(cursor_after),
                            clamped_edge: None,
                            ok: true,
                        },
                    };
                    self.telemetry.push(rec);
                }
                InputInjectOp::Scroll => {
                    let dx_raw = step.dx.unwrap_or(0);
                    let dy_raw = step.dy.unwrap_or(0);
                    let scroll_out = CurveProcessor::process_scroll(&profile, dx_raw, dy_raw);
                    let rec = InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device,
                        synthetic: true,
                        kind: TelemetryEventKind::MouseScroll,
                        capture: CaptureTelemetry {
                            dx_raw: Some(dx_raw),
                            dy_raw: Some(dy_raw),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            applied_gain: Some(scroll_out.applied_gain_y.abs()),
                            dx_out: Some(scroll_out.dx_out),
                            dy_out: Some(scroll_out.dy_out),
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(450),
                            one_way_est_us: Some(225),
                            cursor_after: None,
                            clamped_edge: None,
                            ok: true,
                        },
                    };
                    self.telemetry.push(rec);
                }
                InputInjectOp::Click | InputInjectOp::Button => {
                    let cursor_after = {
                        let c = self.virtual_cursor.lock().expect("kvm cursor lock");
                        [c.0, c.1]
                    };
                    let rec = InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device,
                        synthetic: true,
                        kind: TelemetryEventKind::MouseButton,
                        capture: CaptureTelemetry::default(),
                        transform: TransformTelemetry::default(),
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(400),
                            one_way_est_us: Some(200),
                            cursor_after: Some(cursor_after),
                            clamped_edge: None,
                            ok: true,
                        },
                    };
                    self.telemetry.push(rec);
                }
                InputInjectOp::KeyChord | InputInjectOp::KeyTap => {
                    let chord_str = step
                        .chord
                        .as_deref()
                        .ok_or_else(|| LanxError::invalid_request("key step requires 'chord'"))?;
                    let parsed = hid::parse_chord(chord_str)?;
                    let remap_out = {
                        let remapper = self.remapper.read().expect("kvm remapper lock");
                        remapper.remap(
                            parsed.hid_page,
                            parsed.hid_usage,
                            parsed.modifiers,
                            target_device,
                            target_name,
                            &target_platform,
                            hotkey_profile.as_deref(),
                        )
                    };

                    let redact = redact_text_keys
                        && hid::is_plain_text_key(
                            parsed.hid_page,
                            parsed.hid_usage,
                            parsed.modifiers,
                        );

                    let rec = InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device,
                        synthetic: true,
                        kind: TelemetryEventKind::Key,
                        capture: CaptureTelemetry {
                            hid_page: Some(parsed.hid_page),
                            hid_usage: Some(if redact { 0 } else { parsed.hid_usage }),
                            key_name: Some(if redact {
                                "<redacted>".to_string()
                            } else {
                                hid::format_chord(&parsed)
                            }),
                            mods_raw: parsed.modifiers.bits(),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            hid_usage_out: Some(if redact { 0 } else { remap_out.hid_usage_out }),
                            mods_out: Some(remap_out.mods_out.bits()),
                            key_name_out: Some(if redact {
                                "<redacted>".to_string()
                            } else {
                                remap_out.key_name_out
                            }),
                            matched_hotkey_rule: remap_out.matched_rule_id,
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(420),
                            one_way_est_us: Some(210),
                            cursor_after: None,
                            clamped_edge: None,
                            ok: true,
                        },
                    };
                    self.telemetry.push(rec);
                }
                InputInjectOp::Text => {
                    let text = step.text.as_deref().unwrap_or("");
                    let rec = InputTelemetryRecord {
                        seq: 0,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device,
                        target_device,
                        synthetic: true,
                        kind: TelemetryEventKind::Key,
                        capture: CaptureTelemetry {
                            hid_page: Some(HID_PAGE_KEYBOARD),
                            hid_usage: Some(0),
                            key_name: Some(if redact_text_keys {
                                "<redacted>".to_string()
                            } else {
                                text.to_string()
                            }),
                            mods_raw: ModifierMask::NONE.bits(),
                            ..Default::default()
                        },
                        transform: TransformTelemetry {
                            hid_usage_out: Some(0),
                            mods_out: Some(0),
                            key_name_out: Some(if redact_text_keys {
                                "<redacted>".to_string()
                            } else {
                                text.to_string()
                            }),
                            ..Default::default()
                        },
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(420),
                            one_way_est_us: Some(210),
                            cursor_after: None,
                            clamped_edge: None,
                            ok: true,
                        },
                    };
                    self.telemetry.push(rec);
                }
            }
        }

        Ok(trace_ids)
    }

    async fn tail_telemetry(
        &self,
        req: TailInputEventsRequest,
    ) -> Result<TailInputEventsResponse, LanxError> {
        let target_id = match req.target_device.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                let parsed = s.trim().parse::<NodeId>().map_err(|_| {
                    LanxError::invalid_request(format!(
                        "unresolved target_device '{s}' in tail_telemetry"
                    ))
                })?;
                Some(parsed)
            }
            _ => None,
        };

        let initial = self
            .telemetry
            .query(req.since_seq, target_id, &req.kinds, req.max_events);
        if !initial.events.is_empty() || req.wait_ms == 0 {
            return Ok(initial);
        }

        // No matching events yet and caller requested a wait window: subscribe and wait for live events.
        let mut rx = self.telemetry.subscribe();
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(req.wait_ms.min(15_000));
        let since = req.since_seq.unwrap_or(0);

        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Ok(ev)) => {
                    let matches_seq = ev.seq > since;
                    let matches_target = target_id.map_or(true, |tid| ev.target_device == tid);
                    let matches_kind = req.kinds.is_empty() || req.kinds.contains(&ev.kind);
                    if matches_seq && matches_target && matches_kind {
                        // Brief grace window to batch any immediately following events in the same burst.
                        let grace = (tokio::time::Instant::now() + Duration::from_millis(15))
                            .min(deadline);
                        let _ = tokio::time::sleep_until(grace).await;
                        break;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                    break;
                }
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                    break;
                }
            }
        }

        Ok(self
            .telemetry
            .query(req.since_seq, target_id, &req.kinds, req.max_events))
    }

    fn record_telemetry(&self, record: InputTelemetryRecord) {
        self.telemetry.push(record);
    }

    fn subscribe_telemetry(&self) -> broadcast::Receiver<InputTelemetryRecord> {
        self.telemetry.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use lanx_proto::hid::key;
    use lanx_proto::rpc::MouseButtonKind;
    use lanx_proto::{KvmGateMode, ScreenRect};

    fn setup_win_mac_engine(mac_id: NodeId, udp_fastpath: bool) -> KvmEngine {
        let mut cfg = LanxConfig::default();
        cfg.kvm.udp_fastpath = udp_fastpath;
        cfg.kvm.edge_dwell_ms = 35;
        cfg.kvm.corner_deadzone_px = 32;
        cfg.kvm.topology.screens = vec![
            ScreenRect {
                device: "self".to_string(),
                display_index: 0,
                x: 0,
                y: 0,
                width: 2560,
                height: 1440,
            },
            ScreenRect {
                device: "macbook-pro".to_string(),
                display_index: 0,
                x: 2560,
                y: 0,
                width: 1920,
                height: 1080,
            },
        ];
        let engine = KvmEngine::new(cfg);
        engine.update_topology_peers(
            &[],
            &[TopologyPeer {
                node_id: mac_id,
                device_name: "macbook-pro".to_string(),
                platform: PlatformKind::Macos,
                displays: Vec::new(),
            }],
        );
        engine
    }

    #[test]
    fn peer_removed_between_edge_detection_and_focus_change_cannot_capture_input() {
        let source = NodeId::new_random();
        let id = NodeId::new_random();
        let engine = setup_win_mac_engine(id, true);
        let peer = engine.lookup_peer_info(id);
        let crossing = {
            let mut topo = engine.topology.lock().unwrap();
            assert!(topo.check_local_edge(2559, 720, 5, 0, 100_000).is_none());
            topo.check_local_edge(2559, 720, 5, 0, 140_000).unwrap()
        };
        engine.update_topology_peers(&[], &[]);
        assert!(engine.switch_on_edge(source, crossing, 140_000).is_empty());
        assert!(engine
            .switch_focus_to(source, Some(peer), ScreenEdge::Hotkey, 32768)
            .is_empty());
        assert_eq!(engine.active_target(), "self");
        assert!(!engine.gate().is_remote());
    }

    #[test]
    fn captured_mouse_throttles_prewake_and_uses_configured_transport_for_entry() {
        let source = NodeId::new_random();
        let mac = NodeId::new_random();
        let prewake = KvmOp::TelemetryAck {
            orig_trace_id: 0,
            handle_delay_us: 0,
            cursor_x: 0,
            cursor_y: 0,
            clamped_edge: 0,
            ok: true,
        };

        for udp_fastpath in [true, false] {
            let engine = setup_win_mac_engine(mac, udp_fastpath);
            let move_mouse = |abs_x, mono_us| {
                engine.process_captured_event(
                    source,
                    CapturedInputEvent::MouseMoveRel {
                        dx: 5,
                        dy: 0,
                        abs_x,
                        abs_y: 720,
                        mono_us,
                    },
                )
            };

            for mono_us in [1_000_000, 1_039_999, 1_040_000] {
                let actions = move_mouse(2439, mono_us);
                if udp_fastpath && mono_us != 1_039_999 {
                    assert_eq!(
                        actions,
                        vec![KvmAction::SendFrame {
                            target: mac,
                            frame: KvmFrame::new(0, mono_us as u32, prewake.clone()),
                            prefer_udp: true,
                        }]
                    );
                } else {
                    assert!(actions.is_empty());
                }
            }

            assert!(move_mouse(2559, 1_050_000).is_empty());
            let actions = move_mouse(2559, 1_085_000);
            let sent: Vec<_> = actions
                .iter()
                .filter_map(|action| match action {
                    KvmAction::SendFrame {
                        target,
                        frame,
                        prefer_udp,
                    } => Some((*target, &frame.op, *prefer_udp)),
                    _ => None,
                })
                .collect();
            assert!(matches!(
                sent.as_slice(),
                [(target, KvmOp::EnterScreen { .. }, prefer_udp)]
                    if *target == mac && *prefer_udp == udp_fastpath
            ));
        }
    }

    fn capture_rightward_mouse_move(
        engine: &KvmEngine,
        source: NodeId,
        mono_us: u64,
    ) -> Vec<KvmAction> {
        engine.process_captured_event(
            source,
            CapturedInputEvent::MouseMoveRel {
                dx: 32,
                dy: 0,
                abs_x: 2559,
                abs_y: 720,
                mono_us,
            },
        )
    }

    fn assert_entry_mouse_move(
        engine: &KvmEngine,
        source: NodeId,
        mono_us: u64,
        expected_dt_us: u64,
    ) {
        let mut telemetry = engine.telemetry_ring().subscribe();
        capture_rightward_mouse_move(engine, source, mono_us);
        let frame = telemetry
            .try_recv()
            .expect("first remote mouse move telemetry");
        let peer = engine.active_peer().unwrap();
        let (profile, _) = engine.config.read().unwrap().resolve_target_profile(
            &peer.node_id.to_string(),
            &peer.device_name,
            peer.platform.as_str(),
        );
        assert_eq!(frame.kind, TelemetryEventKind::MouseMove);
        assert_eq!(frame.capture.dt_us, Some(expected_dt_us));
        assert_eq!(frame.transform.curve_mode.as_deref(), Some("power"));
        let gain = frame.transform.applied_gain.expect("power curve gain");
        assert!(
            gain >= profile.base_gain && gain < profile.base_gain * profile.max_multiplier,
            "gain was {gain}"
        );
    }

    #[test]
    fn edge_entry_first_mouse_move_keeps_125_hz_cadence() {
        let source = NodeId::new_random();
        let mac = NodeId::new_random();
        let engine = setup_win_mac_engine(mac, false);

        for mono_us in (1_000_000..1_040_000).step_by(8_000) {
            assert!(capture_rightward_mouse_move(&engine, source, mono_us).is_empty());
        }
        capture_rightward_mouse_move(&engine, source, 1_040_000);
        assert_eq!(engine.active_peer().unwrap().node_id, mac);

        assert_entry_mouse_move(&engine, source, 1_048_000, 8_000);
    }

    #[test]
    fn hotkey_entry_first_mouse_move_uses_conservative_fallback() {
        let source = NodeId::new_random();
        let mac = NodeId::new_random();
        let engine = setup_win_mac_engine(mac, false);
        let target = engine.lookup_peer_info(mac);

        engine.switch_focus_to(source, Some(target.clone()), ScreenEdge::Hotkey, 32768);
        assert_entry_mouse_move(&engine, source, 1_000_000, 16_000);

        engine.switch_focus_to(source, Some(target), ScreenEdge::Hotkey, 32768);
        assert_entry_mouse_move(&engine, source, 1_008_000, 16_000);
    }

    #[tokio::test]
    async fn text_telemetry_redacts_names_and_usages_until_opted_out() {
        let source = NodeId::new_random();
        let target = NodeId::new_random();
        let steps: [InputInjectStep; 2] = serde_json::from_value(serde_json::json!([
            {"op": "key_tap", "chord": "A"},
            {"op": "text", "text": "sample"}
        ]))
        .unwrap();
        let mut opt_out = LanxConfig::default();
        opt_out.kvm.telemetry_redact_text_keys = false;
        for (cfg, key_name, usage, text) in [
            (LanxConfig::default(), "<redacted>", 0, "<redacted>"),
            (opt_out, "A", key::A, "sample"),
        ] {
            let engine = KvmEngine::new(cfg);
            engine.update_topology_peers(
                &[],
                &[TopologyPeer {
                    node_id: target,
                    device_name: "test-mac".into(),
                    platform: PlatformKind::Macos,
                    displays: Vec::new(),
                }],
            );
            engine.switch_focus_to(
                source,
                Some(engine.lookup_peer_info(target)),
                ScreenEdge::Hotkey,
                32768,
            );
            let mut events = engine.telemetry_ring().subscribe();
            let actions = engine.process_captured_event(
                source,
                CapturedInputEvent::Key {
                    usage_page: HID_PAGE_KEYBOARD,
                    usage_id: key::A,
                    pressed: true,
                    modifiers: ModifierMask::NONE,
                    mono_us: 100_000,
                },
            );
            // Redaction applies only to telemetry. The peer must receive the original key.
            assert!(actions.iter().any(|action| matches!(action,
                KvmAction::SendFrame { frame, .. }
                    if matches!(frame.op, KvmOp::KeyEvent { hid_usage: key::A, .. })
            )));
            engine
                .inject_synthetic(source, target, "test-mac", PlatformKind::Macos, &steps)
                .await
                .unwrap();
            for (synthetic, expected_name, expected_usage) in [
                (false, key_name, usage),
                (true, key_name, usage),
                (true, text, 0),
            ] {
                let event = events.try_recv().unwrap();
                assert_eq!(event.synthetic, synthetic);
                assert_eq!(event.capture.key_name.as_deref(), Some(expected_name));
                assert_eq!(event.transform.key_name_out.as_deref(), Some(expected_name));
                assert_eq!(event.capture.hid_usage, Some(expected_usage));
                assert_eq!(event.transform.hid_usage_out, Some(expected_usage));
            }
        }
    }

    #[tokio::test]
    async fn synthetic_inject_and_tail_telemetry_end_to_end() {
        let cfg = LanxConfig::default();
        let engine = KvmEngine::new(cfg);

        let src = NodeId::new_random();
        let mac = NodeId::new_random();

        let mut steps = Vec::new();
        for _ in 0..10 {
            steps.push(InputInjectStep {
                op: InputInjectOp::MoveRel,
                dx: Some(12),
                dy: Some(-4),
                x: None,
                y: None,
                normalized: false,
                button: MouseButtonKind::Left,
                down: None,
                chord: None,
                text: None,
                ms: None,
            });
        }
        steps.push(InputInjectStep {
            op: InputInjectOp::KeyChord,
            dx: None,
            dy: None,
            x: None,
            y: None,
            normalized: false,
            button: MouseButtonKind::Left,
            down: None,
            chord: Some("Ctrl+C".to_string()),
            text: None,
            ms: None,
        });

        let trace_ids = engine
            .inject_synthetic(src, mac, "macbook-pro", PlatformKind::Macos, &steps)
            .await
            .unwrap();
        assert_eq!(trace_ids.len(), 11);

        let resp = engine
            .tail_telemetry(TailInputEventsRequest {
                target_device: Some(mac.to_string()),
                wait_ms: 0,
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(resp.events.len(), 11);
        assert_eq!(resp.summary.event_count, 11);
        assert!(resp.summary.mean_applied_gain.unwrap() > 1.0);
        assert!(resp.summary.max_applied_gain.unwrap() >= resp.summary.mean_applied_gain.unwrap());
        assert_eq!(
            resp.summary
                .matched_hotkey_rules
                .get("win_ctrl_c_to_mac_cmd_c"),
            Some(&1)
        );
    }

    #[test]
    fn in_hook_panic_chord_recovers_sub_millisecond_and_emits_held_key_releases() {
        let src = NodeId::new_random();
        let mac = NodeId::new_random();
        let engine = setup_win_mac_engine(mac, true);

        // Focus remote macOS target.
        let enter_actions = engine.switch_focus_to(
            src,
            Some(PeerTargetInfo {
                node_id: mac,
                device_name: "macbook-pro".to_string(),
                platform: PlatformKind::Macos,
            }),
            ScreenEdge::Hotkey,
            32768,
        );
        assert!(enter_actions
            .iter()
            .any(|a| matches!(a, KvmAction::SetCursorCaptured(true))));
        assert!(engine.gate().is_remote());

        // Hold Shift + Left Mouse Button while focused on remote peer.
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::Key {
                usage_page: HID_PAGE_KEYBOARD,
                usage_id: key::LEFT_SHIFT,
                pressed: true,
                modifiers: ModifierMask::LSHIFT,
                mono_us: 100_000,
            },
        );
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseButton {
                button: 1,
                pressed: true,
                mono_us: 101_000,
            },
        );

        // Press hardware panic chord Ctrl+Alt+Shift+Escape and verify < 1 ms recovery!
        let panic_mods = ModifierMask::LCTRL | ModifierMask::LALT | ModifierMask::LSHIFT;
        let t0 = Instant::now();
        let actions = engine.process_captured_event(
            src,
            CapturedInputEvent::Key {
                usage_page: HID_PAGE_KEYBOARD,
                usage_id: key::ESCAPE,
                pressed: true,
                modifiers: panic_mods,
                mono_us: 102_000,
            },
        );
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(1),
            "panic chord recovery exceeded 1ms: {elapsed:?}"
        );
        assert_eq!(engine.gate().mode(), KvmGateMode::Local);
        assert_eq!(engine.gate().last_panic_reason(), PanicReason::HardwareChord);
        assert_eq!(engine.active_target(), "self");

        let sent_ops: Vec<&KvmOp> = actions
            .iter()
            .filter_map(|a| match a {
                KvmAction::SendFrame { frame, .. } => Some(&frame.op),
                _ => None,
            })
            .collect();
        assert!(sent_ops.contains(&&KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::LEFT_SHIFT,
            down: false,
            mods: 0,
        }));
        assert!(sent_ops.contains(&&KvmOp::MouseButton {
            button: 1,
            down: false,
            mods: 0,
        }));
        assert!(sent_ops.contains(&&KvmOp::ResetAllInputs {
            reason: ResetReason::PanicKey,
        }));
        assert!(actions
            .iter()
            .any(|a| matches!(a, KvmAction::SetCursorCaptured(false))));
        assert!(actions.iter().any(|a| matches!(
            a,
            KvmAction::PanicReleased {
                reason: PanicReason::HardwareChord,
                previous_target: Some(id)
            } if *id == mac
        )));
    }

    #[test]
    fn stuck_modifier_released_on_edge_leave_and_peer_disconnect() {
        let src = NodeId::new_random();
        let mac = NodeId::new_random();
        let engine = setup_win_mac_engine(mac, true);

        // --- Part A: Edge leave releases Shift + LeftButton + ResetAllInputs ---
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseMoveRel {
                dx: 5,
                dy: 0,
                abs_x: 2559,
                abs_y: 720,
                mono_us: 1_000_000,
            },
        );
        let switch_actions = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseMoveRel {
                dx: 5,
                dy: 0,
                abs_x: 2559,
                abs_y: 720,
                mono_us: 1_040_000,
            },
        );
        assert!(switch_actions
            .iter()
            .any(|a| matches!(a, KvmAction::SwitchFocus { active, .. } if active == &mac.to_string())));

        // Hold Shift + LeftButton on remote peer.
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::Key {
                usage_page: HID_PAGE_KEYBOARD,
                usage_id: key::LEFT_SHIFT,
                pressed: true,
                modifiers: ModifierMask::LSHIFT,
                mono_us: 1_100_000,
            },
        );
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseButton {
                button: 1,
                pressed: true,
                mono_us: 1_101_000,
            },
        );

        // Move back across left edge of macOS screen to return to Local!
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseMoveRel {
                dx: -10,
                dy: 0,
                abs_x: 0,
                abs_y: 0,
                mono_us: 1_200_000,
            },
        );
        let leave_actions = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseMoveRel {
                dx: -10,
                dy: 0,
                abs_x: 0,
                abs_y: 0,
                mono_us: 1_240_000,
            },
        );

        assert_eq!(engine.active_target(), "self");
        assert_eq!(engine.gate().mode(), KvmGateMode::Local);
        let leave_ops: Vec<&KvmOp> = leave_actions
            .iter()
            .filter_map(|a| match a {
                KvmAction::SendFrame { frame, .. } => Some(&frame.op),
                _ => None,
            })
            .collect();
        assert!(leave_ops.contains(&&KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::LEFT_SHIFT,
            down: false,
            mods: 0,
        }));
        assert!(leave_ops.contains(&&KvmOp::MouseButton {
            button: 1,
            down: false,
            mods: 0,
        }));
        assert!(leave_ops.contains(&&KvmOp::ResetAllInputs {
            reason: ResetReason::FocusSwitch,
        }));
        assert!(leave_ops
            .iter()
            .any(|op| matches!(op, KvmOp::LeaveScreen { .. })));

        // --- Part B: PeerDisconnected while holding Shift + LeftButton ---
        let _ = engine.switch_focus_to(
            src,
            Some(PeerTargetInfo {
                node_id: mac,
                device_name: "macbook-pro".to_string(),
                platform: PlatformKind::Macos,
            }),
            ScreenEdge::Hotkey,
            32768,
        );
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::Key {
                usage_page: HID_PAGE_KEYBOARD,
                usage_id: key::LEFT_SHIFT,
                pressed: true,
                modifiers: ModifierMask::LSHIFT,
                mono_us: 2_000_000,
            },
        );
        let _ = engine.process_captured_event(
            src,
            CapturedInputEvent::MouseButton {
                button: 1,
                pressed: true,
                mono_us: 2_001_000,
            },
        );

        let drop_actions = engine.handle_peer_disconnected(src, mac);
        assert_eq!(engine.active_target(), "self");
        assert_eq!(engine.gate().mode(), KvmGateMode::Local);
        assert_eq!(
            engine.gate().last_panic_reason(),
            PanicReason::PeerDisconnected
        );

        let drop_ops: Vec<&KvmOp> = drop_actions
            .iter()
            .filter_map(|a| match a {
                KvmAction::SendFrame { frame, .. } => Some(&frame.op),
                _ => None,
            })
            .collect();
        assert!(drop_ops.contains(&&KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::LEFT_SHIFT,
            down: false,
            mods: 0,
        }));
        assert!(drop_ops.contains(&&KvmOp::MouseButton {
            button: 1,
            down: false,
            mods: 0,
        }));
        assert!(drop_ops.contains(&&KvmOp::ResetAllInputs {
            reason: ResetReason::Watchdog,
        }));
    }
}
