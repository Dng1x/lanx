//! Background KVM bridge connecting `PlatformAdapter` native capture/injection hooks,
//! `KvmEngine` 2D topology/curves/remapper/held-key safety, the independent `250 ms`
//! OS watchdog thread, and `MeshTransport` Fast-Path UDP / Control TCP frames.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{broadcast, mpsc, watch};

use lanx_kvm::topology::{display_coord_dimensions, EDGE_SNAP_TOLERANCE_PX};
use lanx_kvm::{
    entry_pixel_coords_for_dimensions, HeldInputState, KvmAction, KvmEngine, KvmWatchdog,
    PeerTargetInfo, TopologyPeer, DEFAULT_WATCHDOG_TIMEOUT_MS,
};
use lanx_proto::hid::ModifierMask;
use lanx_proto::kvm_capture::{
    now_mono_us, AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, NoopCaptureGuard, PanicReason,
};
use lanx_proto::rpc::{DeviceInfoSnapshot, DisplayInfo, GatewayEvent};
use lanx_proto::wire::{KvmFrame, KvmOp, ScreenEdge, KVM_FLAG_KEEP_AWAKE};
use lanx_proto::{
    IncomingKvmFrame, KvmBackend, LanxConfig, LanxError, MeshEvent, MeshTransport, NodeId,
    PeerConnectionInfo, PlatformAdapter, PlatformKind, ResetReason,
};

use crate::config_store::ConfigStore;

/// Async runtime heartbeat interval checked by the independent 250 ms OS watchdog thread.
pub const HEARTBEAT_INTERVAL_MS: u64 = 50;

const KEEP_AWAKE_ACTIVE_INTERVAL: Duration = Duration::from_millis(10);

fn keepawake_interval(platform: &PlatformKind, idle: Duration) -> Option<Duration> {
    match platform {
        PlatformKind::Android | PlatformKind::Macos if idle < Duration::from_secs(2) => {
            Some(KEEP_AWAKE_ACTIVE_INTERVAL)
        }
        PlatformKind::Macos if idle < Duration::from_secs(60) => Some(Duration::from_millis(50)),
        _ => None,
    }
}

/// Live KVM bridge coordinating capture hooks, OS watchdog, mesh KVM frames, and focus switches.
pub struct KvmBridge {
    pub(crate) audio_mixer: Arc<crate::engine::audio::mixer::AudioMixer>,
    config_store: Arc<ConfigStore>,
    mesh: Arc<dyn MeshTransport>,
    platform: Arc<dyn PlatformAdapter>,
    kvm_backend: Arc<dyn KvmBackend>,
    kvm_engine: Arc<KvmEngine>,
    same_kvm_instance: bool,
    gate: Arc<AtomicKvmGate>,
    events_tx: broadcast::Sender<GatewayEvent>,
    event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    capture_guard: Mutex<Option<Box<dyn KvmCaptureGuard>>>,
    watchdog: Mutex<Option<KvmWatchdog>>,
    remote_held: Mutex<HashMap<NodeId, HeldInputState>>,
    local_displays: RwLock<Vec<DisplayInfo>>,
    peer_info_cache: Arc<RwLock<HashMap<NodeId, DeviceInfoSnapshot>>>,
    /// Tracks the most recent inbound KVM host and activity for Wi-Fi keep-awake pulses.
    active_inbound_host: Mutex<Option<(NodeId, Instant)>>,
}

impl KvmBridge {
    /// Starts the KVM bridge: populates initial topology, starts OS capture hook (if `kvm.enabled`),
    /// spawns the independent 250 ms OS watchdog thread, and spawns the Tokio bridge loop.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        config_store: Arc<ConfigStore>,
        mesh: Arc<dyn MeshTransport>,
        platform: Arc<dyn PlatformAdapter>,
        kvm_backend: Arc<dyn KvmBackend>,
        kvm_engine: Arc<KvmEngine>,
        same_kvm_instance: bool,
        events_tx: broadcast::Sender<GatewayEvent>,
        peer_info_cache: Arc<RwLock<HashMap<NodeId, DeviceInfoSnapshot>>>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let gate = kvm_engine.gate();
        let (cfg, _) = config_store.snapshot();
        kvm_engine.set_local_identity(mesh.local_node_id(), cfg.node.device_name.clone());
        kvm_engine.set_local_platform(platform.platform_kind());

        let (event_tx, event_rx) = mpsc::unbounded_channel::<CapturedInputEvent>();

        // Start native OS capture if KVM is enabled (NoopCaptureGuard in headless/test mode).
        let guard: Option<Box<dyn KvmCaptureGuard>> = if cfg.kvm.enabled {
            match platform.start_kvm_capture(Arc::clone(&gate), event_tx.clone()) {
                Ok(g) => Some(g),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "platform.start_kvm_capture unavailable; continuing with no-op capture guard"
                    );
                    Some(Box::new(NoopCaptureGuard))
                }
            }
        } else {
            None
        };

        // Spawn independent 250 ms OS watchdog thread outside Tokio!
        let wd_platform = Arc::clone(&platform);
        let wd_event_tx = event_tx.clone();
        let watchdog = KvmWatchdog::spawn(
            Arc::clone(&gate),
            DEFAULT_WATCHDOG_TIMEOUT_MS,
            Arc::new(move |reason| {
                // Synchronous emergency cursor unlock directly from OS thread.
                if let Err(e) = wd_platform.set_cursor_captured(false) {
                    tracing::warn!(error = %e, "watchdog cursor unlock callback returned error");
                }
                let _ = wd_event_tx.send(CapturedInputEvent::PanicTriggered {
                    reason,
                    mono_us: now_mono_us(),
                });
            }),
        );

        let bridge = Arc::new(Self {
            audio_mixer: Arc::default(),
            config_store,
            mesh,
            platform,
            kvm_backend,
            kvm_engine,
            same_kvm_instance,
            gate,
            events_tx,
            event_tx,
            capture_guard: Mutex::new(guard),
            watchdog: Mutex::new(Some(watchdog)),
            remote_held: Mutex::new(HashMap::new()),
            local_displays: RwLock::new(Vec::new()),
            peer_info_cache,
            active_inbound_host: Mutex::new(None),
        });

        // Populate initial local displays & connected peer topology.
        bridge.refresh_topology().await;

        // If `LanxEngine::start_with_kvm` supplied a distinct custom `KvmBackend`, forward
        // `KvmEngine` telemetry records into it so `tail_input_events` sees live bridge events.
        if !same_kvm_instance {
            let mut rx = bridge.kvm_engine.subscribe_telemetry();
            let backend = Arc::clone(&bridge.kvm_backend);
            let mut stop_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        res = rx.recv() => {
                            match res {
                                Ok(rec) => backend.record_telemetry(rec),
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
        }

        // Spawn the main async KVM bridge loop.
        let loop_bridge = Arc::clone(&bridge);
        tokio::spawn(async move {
            loop_bridge.run_loop(event_rx, shutdown_rx).await;
        });

        bridge
    }

    /// Returns the shared lock-free `AtomicKvmGate`.
    pub fn gate(&self) -> Arc<AtomicKvmGate> {
        Arc::clone(&self.gate)
    }

    /// Returns a sender for feeding `CapturedInputEvent`s directly into the KVM bridge pipeline.
    pub fn capture_sender(&self) -> mpsc::UnboundedSender<CapturedInputEvent> {
        self.event_tx.clone()
    }

    /// Returns a reference to the underlying `KvmEngine`.
    pub fn kvm_engine(&self) -> &Arc<KvmEngine> {
        &self.kvm_engine
    }

    /// Cleanly stops native capture hooks and joins the independent OS watchdog thread.
    pub fn stop(&self) {
        if let Some(guard) = self.capture_guard.lock().expect("capture_guard lock").take() {
            guard.stop();
        }
        if let Some(mut wd) = self.watchdog.lock().expect("watchdog lock").take() {
            wd.stop();
        }
        self.gate.release_local(PanicReason::ExplicitRelease);
        let _ = self.platform.set_cursor_captured(false);
    }

    /// Refreshes local displays (via `PlatformAdapter::device_info`) and connected peers inside
    /// `KvmEngine`'s 2D topology. Never call this inside `run_loop` — platform queries may spawn
    /// subprocesses (e.g. Android `dumpsys`) that would stall KVM packet delivery.
    pub async fn refresh_topology(&self) {
        let (cfg, _) = self.config_store.snapshot();
        let local_id = self.mesh.local_node_id();
        if let Ok(info) = self
            .platform
            .device_info(local_id, &cfg.node.device_name, env!("CARGO_PKG_VERSION"))
            .await
        {
            self.update_local_displays(info.displays).await;
        } else {
            self.refresh_topology_peers_only().await;
        }
    }

    /// Updates cached local display geometry and refreshes `KvmEngine`'s 2D topology.
    pub async fn update_local_displays(&self, displays: Vec<DisplayInfo>) {
        *self
            .local_displays
            .write()
            .expect("local_displays lock") = displays;
        self.refresh_topology_peers_only().await;
    }

    /// Rebuilds `KvmEngine`'s 2D peer topology using already-cached `local_displays` and
    /// `peer_info_cache` (fast, non-blocking, safe to call on peer connect/disconnect/device.info).
    pub async fn refresh_topology_peers_only(&self) {
        let connected = self.mesh.connected_peers().await;
        let actions = self.sync_topology_peers(&connected);
        self.execute_actions(actions).await;
    }

    fn sync_topology_peers(&self, connected: &[PeerConnectionInfo]) -> Vec<KvmAction> {
        let (cfg, _) = self.config_store.snapshot();
        // Keep both snapshots current until the rebuild is applied.
        let local_displays = self.local_displays.read().expect("local_displays lock");
        let cache = self.peer_info_cache.read().expect("peer info cache lock");
        let peers: Vec<TopologyPeer> = connected
            .iter()
            .filter_map(|p| {
                let info = cache.get(&p.node_id);
                let name = info.map_or(p.device_name.as_str(), |info| info.device_name.as_str());
                let policy = cfg.effective_peer_policy(&p.node_id.to_string(), name);
                (policy.enabled && policy.kvm_enabled).then(|| TopologyPeer {
                    node_id: p.node_id,
                    device_name: name.to_owned(),
                    platform: p.platform.clone(),
                    displays: info.map(|info| info.displays.clone()).unwrap_or_default(),
                })
            })
            .collect();

        self.kvm_engine
            .update_topology_peers(&local_displays, &peers);

        // A refresh can see a lost peer before PeerDisconnected arrives.
        // Check membership, since a hotkey target need not have a screen.
        let Some(active) = self.kvm_engine.active_peer() else {
            return Vec::new();
        };
        if !connected.iter().any(|p| p.node_id == active.node_id) {
            return self
                .kvm_engine
                .handle_peer_disconnected(self.mesh.local_node_id(), active.node_id);
        }
        if !cfg.kvm.enabled || !peers.iter().any(|p| p.node_id == active.node_id) {
            return self.kvm_engine.switch_focus_to(
                self.mesh.local_node_id(),
                None,
                ScreenEdge::Hotkey,
                32768,
            );
        }
        Vec::new()
    }

    /// Handles hot-reloaded configuration changes for KVM.
    pub async fn on_config_reloaded(&self, cfg: &LanxConfig) {
        if !self.same_kvm_instance {
            self.kvm_engine.apply_config(cfg);
        }
        // Apply peer policy before a potentially slow platform display query.
        self.refresh_topology_peers_only().await;
        self.refresh_topology().await;

        if cfg.kvm.enabled {
            let needs_capture = self
                .capture_guard
                .lock()
                .expect("capture_guard lock")
                .is_none();
            if needs_capture {
                let guard = match self
                    .platform
                    .start_kvm_capture(Arc::clone(&self.gate), self.event_tx.clone())
                {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to start KVM capture after config reload");
                        Box::new(NoopCaptureGuard)
                    }
                };
                *self.capture_guard.lock().expect("capture_guard lock") = Some(guard);
            }
        } else {
            if let Some(guard) = self.capture_guard.lock().expect("capture_guard lock").take() {
                guard.stop();
            }
        }
    }

    /// Programmatically switches KVM focus (`None` = `"self"`), cleanly releasing held inputs,
    /// sending `LeaveScreen` / `EnterScreen`, updating `AtomicKvmGate` + cursor capture, and
    /// broadcasting `GatewayEvent::KvmFocusChanged`.
    pub async fn switch_focus(&self, target: Option<PeerTargetInfo>) -> Result<String, LanxError> {
        if let Some(peer) = &target {
            let (cfg, _) = self.config_store.snapshot();
            let policy = cfg.effective_peer_policy(&peer.node_id.to_string(), &peer.device_name);
            if !policy.enabled || !policy.kvm_enabled {
                return Err(LanxError::permission_denied(
                    "KVM is disabled for this peer",
                ));
            }
        }
        let needs_local = self
            .local_displays
            .read()
            .expect("local_displays lock")
            .is_empty();
        if needs_local {
            self.refresh_topology().await;
        } else {
            self.refresh_topology_peers_only().await;
        }
        let local_id = self.mesh.local_node_id();
        let requested = target.as_ref().map(|peer| peer.node_id);
        let actions =
            self.kvm_engine
                .switch_focus_to(local_id, target, ScreenEdge::Hotkey, 32768);
        if let Some(id) = requested.filter(|_| actions.is_empty()) {
            return Err(LanxError::device_not_found(&id.to_string()));
        }
        self.execute_actions(actions).await;
        Ok(self.kvm_engine.active_target())
    }

    async fn run_loop(
        self: Arc<Self>,
        mut event_rx: mpsc::UnboundedReceiver<CapturedInputEvent>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut heartbeat = tokio::time::interval(Duration::from_millis(HEARTBEAT_INTERVAL_MS));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let platform = self.platform.platform_kind();
        let use_wifi_keepawake = keepawake_interval(&platform, Duration::ZERO).is_some();
        let mut wifi_keepawake = tokio::time::interval(KEEP_AWAKE_ACTIVE_INTERVAL);
        wifi_keepawake.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_keepawake_pulse = None;
        let mut mesh_rx = self.mesh.subscribe_events();
        let local_id = self.mesh.local_node_id();

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = heartbeat.tick() => {
                    self.gate.touch_heartbeat();
                }
                tick = wifi_keepawake.tick(), if use_wifi_keepawake => {
                    let (host_id, interval) = {
                        let mut guard = self
                            .active_inbound_host
                            .lock()
                            .expect("active_inbound_host lock");
                        let Some((host, last_inbound)) = *guard else {
                            continue;
                        };
                        let Some(interval) = keepawake_interval(&platform, last_inbound.elapsed()) else {
                            *guard = None;
                            continue;
                        };
                        (host, interval)
                    };
                    if last_keepawake_pulse.is_some_and(|(host, last)| {
                        host == host_id && tick - last < interval
                    }) {
                        continue;
                    }
                    last_keepawake_pulse = Some((host_id, tick));
                    let mono32 = (now_mono_us() & 0xFFFF_FFFF) as u32;
                    let pulse = KvmFrame::new(
                        0,
                        mono32,
                        KvmOp::TelemetryAck {
                            orig_trace_id: 0,
                            handle_delay_us: 0,
                            cursor_x: 0,
                            cursor_y: 0,
                            clamped_edge: 0,
                            ok: true,
                        },
                    )
                    .with_flags(KVM_FLAG_KEEP_AWAKE);
                    let _ = self.mesh.send_kvm(host_id, pulse, true).await;
                }
                maybe_ev = event_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    let is_panic = matches!(ev, CapturedInputEvent::PanicTriggered { .. });
                    if !is_panic && !self.config_store.snapshot().0.kvm.enabled {
                        continue;
                    }
                    let actions = self.kvm_engine.process_captured_event(local_id, ev);
                    self.execute_actions(actions).await;
                }
                mesh_res = mesh_rx.recv() => {
                    match mesh_res {
                        Ok(MeshEvent::KvmFrame(incoming)) => {
                            self.handle_incoming_kvm_frame(incoming, &platform).await;
                        }
                        Ok(MeshEvent::PeerConnected(_)) => {
                            self.refresh_topology_peers_only().await;
                        }
                        Ok(MeshEvent::PeerUpdated(_)) => {
                            // RTT heartbeats (`sys.pong`) fire `PeerUpdated` every few seconds and
                            // never alter screen geometry; refreshing topology here previously
                            // stalled the KVM loop for ~200 ms on Android and reset edge dwell.
                        }
                        Ok(MeshEvent::PeerDisconnected(peer_id)) => {
                            {
                                let mut host = self
                                    .active_inbound_host
                                    .lock()
                                    .expect("active_inbound_host lock");
                                if host.is_some_and(|(active, _)| active == peer_id) {
                                    *host = None;
                                }
                            }
                            // 1. Sender-side cleanup if disconnected peer was our active target.
                            let actions = self.kvm_engine.handle_peer_disconnected(local_id, peer_id);
                            self.execute_actions(actions).await;

                            // 2. Receiver-side cleanup: release any keys/buttons held by that peer on us.
                            self.release_remote_held_inputs(peer_id, ResetReason::Watchdog).await;

                            self.refresh_topology_peers_only().await;
                        }
                        Ok(MeshEvent::ControlEnvelope(_) | MeshEvent::AudioFrame(_)) => {}
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }

        self.stop();
    }

    async fn handle_incoming_kvm_frame(&self, incoming: IncomingKvmFrame, platform: &PlatformKind) {
        let from = incoming.from;
        let frame = incoming.frame;
        let use_wifi_keepawake = keepawake_interval(platform, Duration::ZERO).is_some();

        if let KvmOp::TelemetryAck { orig_trace_id, .. } = &frame.op {
            if *orig_trace_id != 0 {
                self.kvm_engine
                    .handle_telemetry_ack(from, &frame.op, incoming.received_mono_us);
            } else if use_wifi_keepawake && frame.kvm_flags & KVM_FLAG_KEEP_AWAKE == 0 {
                // A pre-wake request starts the pulse timer. Periodic pulses leave it alone.
                *self
                    .active_inbound_host
                    .lock()
                    .expect("active_inbound_host lock") = Some((from, Instant::now()));
            }
            return;
        }

        let started = Instant::now();
        if use_wifi_keepawake {
            let mut host = self
                .active_inbound_host
                .lock()
                .expect("active_inbound_host lock");
            if matches!(
                frame.op,
                KvmOp::LeaveScreen { .. } | KvmOp::ResetAllInputs { .. }
            ) {
                // macOS keeps pulsing through warm standby after the host leaves.
                if *platform == PlatformKind::Android
                    && host.is_some_and(|(active, _)| active == from)
                {
                    *host = None;
                }
            } else {
                *host = Some((from, started));
            }
        }
        let inject_res: Result<(i32, i32), LanxError> = match &frame.op {
            KvmOp::EnterScreen {
                edge,
                pos_norm,
                display_idx,
                ..
            } => {
                // Clear any stale receiver-side held state for this peer on fresh entry.
                if let Some(state) = self
                    .remote_held
                    .lock()
                    .expect("remote_held lock")
                    .get_mut(&from)
                {
                    state.clear();
                }

                if matches!(platform, PlatformKind::Linux | PlatformKind::Other(_)) {
                    let (wx, wy) = self.compute_local_entry_pixel(*edge, *pos_norm, *display_idx);
                    if let Err(e) = self.platform.warp_cursor(wx, wy) {
                        tracing::debug!(error = %e, "warp_cursor on EnterScreen failed");
                    }
                }
                // Windows and macOS warp inside injection using live display bounds. Android's
                // relative pointer wakes in place. Use the adapter's cursor position for the ACK.
                self.platform.inject_kvm_op(&frame.op).await
            }
            KvmOp::LeaveScreen { .. } => {
                self.release_remote_held_inputs(from, ResetReason::FocusSwitch)
                    .await;
                self.platform.inject_kvm_op(&frame.op).await
            }
            KvmOp::ResetAllInputs { reason } => {
                self.release_remote_held_inputs(from, *reason).await;
                self.platform.inject_kvm_op(&frame.op).await
            }
            op => {
                // Track receiver-side held state so abrupt disconnects never leave stuck keys.
                match op {
                    KvmOp::KeyEvent {
                        hid_page,
                        hid_usage,
                        down,
                        mods,
                    } => {
                        let mut map = self.remote_held.lock().expect("remote_held lock");
                        map.entry(from).or_default().record_key_direct(
                            *hid_page,
                            *hid_usage,
                            *down,
                            ModifierMask::from_bits(*mods),
                        );
                    }
                    KvmOp::MouseButton { button, down, .. } => {
                        let mut map = self.remote_held.lock().expect("remote_held lock");
                        map.entry(from)
                            .or_default()
                            .record_mouse_button(*button, *down);
                    }
                    _ => {}
                }
                self.platform.inject_kvm_op(op).await
            }
        };

        // Reply with TelemetryAck whenever trace_id != 0 (or WANT_TELEMETRY_ACK is set).
        if frame.trace_id != 0 || frame.want_telemetry_ack() {
            let (cursor, ok) = match inject_res {
                Ok(pos) => (pos, true),
                Err(e) => {
                    tracing::debug!(from = %from, error = %e, "platform.inject_kvm_op failed");
                    ((0, 0), false)
                }
            };
            let clamped_edge = if ok {
                self.detect_local_clamped_edge(cursor.0, cursor.1)
            } else {
                0
            };
            let ack = KvmFrame::new(
                frame.trace_id,
                frame.sender_mono_us,
                KvmOp::TelemetryAck {
                    orig_trace_id: frame.trace_id,
                    handle_delay_us: started.elapsed().as_micros() as u32,
                    cursor_x: cursor.0,
                    cursor_y: cursor.1,
                    clamped_edge,
                    ok,
                },
            );
            let _ = self.mesh.send_kvm(from, ack, incoming.via_udp).await;
        }
    }

    async fn release_remote_held_inputs(&self, peer_id: NodeId, reason: ResetReason) {
        let ops = {
            let mut map = self.remote_held.lock().expect("remote_held lock");
            match map.get_mut(&peer_id) {
                Some(state) if !state.is_empty() => state.drain_release_ops(reason),
                _ => Vec::new(),
            }
        };
        for op in ops {
            if matches!(op, KvmOp::ResetAllInputs { .. }) {
                continue;
            }
            let _ = self.platform.inject_kvm_op(&op).await;
        }
    }

    async fn execute_actions(&self, actions: Vec<KvmAction>) {
        for action in actions {
            match action {
                KvmAction::SendFrame {
                    target,
                    frame,
                    prefer_udp,
                } => {
                    if let Err(e) = self.mesh.send_kvm(target, frame, prefer_udp).await {
                        tracing::debug!(target = %target, error = %e, "send_kvm failed");
                    }
                }
                KvmAction::SetCursorCaptured(captured) => {
                    if let Err(e) = self.platform.set_cursor_captured(captured) {
                        tracing::debug!(captured, error = %e, "platform.set_cursor_captured failed");
                    }
                }
                KvmAction::WarpLocalCursor { x, y } => {
                    if let Err(e) = self.platform.warp_cursor(x, y) {
                        tracing::debug!(x, y, error = %e, "platform.warp_cursor failed");
                    }
                }
                KvmAction::SwitchFocus { active, .. } => {
                    self.audio_mixer.set_kvm_focus_target(&active);
                    tracing::info!(active_target = %active, "KVM focus switched");
                    if !self.same_kvm_instance {
                        let target_opt = if active == "self" {
                            None
                        } else {
                            active.parse::<NodeId>().ok()
                        };
                        let _ = self.kvm_backend.set_active_target(target_opt).await;
                    }
                    let _ = self.events_tx.send(GatewayEvent::KvmFocusChanged {
                        active_target: active,
                    });
                }
                KvmAction::PanicReleased {
                    reason,
                    previous_target,
                } => {
                    tracing::warn!(
                        ?reason,
                        ?previous_target,
                        "KVM panic released; local control restored"
                    );
                    let _ = self.platform.set_cursor_captured(false);
                }
            }
        }
    }

    fn compute_local_entry_pixel(
        &self,
        edge: ScreenEdge,
        pos_norm: u16,
        display_idx: u8,
    ) -> (i32, i32) {
        let displays = self.local_displays.read().expect("local_displays lock");
        let disp = displays
            .iter()
            .find(|d| d.index == u32::from(display_idx))
            .or_else(|| displays.iter().find(|d| d.is_primary))
            .or_else(|| displays.first());
        let (x, y, w, h) = match disp {
            Some(d) => {
                let (w, h) = display_coord_dimensions(&self.platform.platform_kind(), d);
                (d.x, d.y, w, h)
            }
            None => (0, 0, 1920, 1080),
        };
        entry_pixel_coords_for_dimensions(x, y, w, h, edge, pos_norm)
    }

    fn detect_local_clamped_edge(&self, cx: i32, cy: i32) -> u8 {
        let displays = self.local_displays.read().expect("local_displays lock");
        detect_clamped_edge(&displays, &self.platform.platform_kind(), cx, cy)
    }
}

#[derive(Clone, Copy)]
struct DisplayBounds {
    left: i64,
    top: i64,
    right: i64,
    bottom: i64,
}

fn detect_clamped_edge(displays: &[DisplayInfo], platform: &PlatformKind, cx: i32, cy: i32) -> u8 {
    let (x, y) = (i64::from(cx), i64::from(cy));
    let tolerance = i64::from(EDGE_SNAP_TOLERANCE_PX);
    let bounds = displays.iter().map(|d| {
        let (width, height) = display_coord_dimensions(platform, d);
        let (left, top) = (i64::from(d.x), i64::from(d.y));
        DisplayBounds {
            left,
            top,
            right: left + i64::from(width) - 1,
            bottom: top + i64::from(height) - 1,
        }
    });

    let Some(screen) = (if displays.len() == 1 {
        bounds.clone().next()
    } else {
        bounds
            .clone()
            .filter_map(|screen| {
                let dx = (x - x.clamp(screen.left, screen.right)).abs();
                let dy = (y - y.clamp(screen.top, screen.bottom)).abs();
                (dx.max(dy) <= tolerance).then(|| (dx * dx + dy * dy, screen))
            })
            .min_by_key(|(distance, _)| *distance)
            .map(|(_, screen)| screen)
    }) else {
        return 0;
    };

    // Compare exclusive boundaries so consecutive pixels (e.g. 2559 and 2560) touch.
    let covers_y = |other: &DisplayBounds| (other.top..=other.bottom).contains(&y);
    let covers_x = |other: &DisplayBounds| (other.left..=other.right).contains(&x);
    if x <= screen.left
        && !bounds.clone().any(|other| {
            other.left < screen.left
                && (other.right + 1 - screen.left).abs() <= tolerance
                && covers_y(&other)
        })
    {
        1
    } else if x >= screen.right
        && !bounds.clone().any(|other| {
            other.right > screen.right
                && (other.left - (screen.right + 1)).abs() <= tolerance
                && covers_y(&other)
        })
    {
        2
    } else if y <= screen.top
        && !bounds.clone().any(|other| {
            other.top < screen.top
                && (other.bottom + 1 - screen.top).abs() <= tolerance
                && covers_x(&other)
        })
    {
        3
    } else if y >= screen.bottom
        && !bounds.clone().any(|other| {
            other.bottom > screen.bottom
                && (other.top - (screen.bottom + 1)).abs() <= tolerance
                && covers_x(&other)
        })
    {
        4
    } else {
        0
    }
}

impl Drop for KvmBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepawake_intervals_change_at_platform_idle_thresholds() {
        let active = Some(Duration::from_millis(10));
        let standby = Some(Duration::from_millis(50));
        for (idle_ms, android, macos) in [
            (0, active, active),
            (1_999, active, active),
            (2_000, None, standby),
            (59_999, None, standby),
            (60_000, None, None),
        ] {
            let idle = Duration::from_millis(idle_ms);
            assert_eq!(keepawake_interval(&PlatformKind::Android, idle), android);
            assert_eq!(keepawake_interval(&PlatformKind::Macos, idle), macos);
            assert_eq!(keepawake_interval(&PlatformKind::Windows, idle), None);
        }
    }

    #[tokio::test]
    async fn macos_prewake_starts_pulses_that_survive_focus_leave_without_feedback() {
        use lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform};
        use lanx_proto::CapabilitySet;

        let tmp = tempfile::tempdir().unwrap();
        let config = LanxConfig::initialized();
        let store = ConfigStore::new(tmp.path().join("config.toml"), config.clone()).unwrap();
        let engine = Arc::new(KvmEngine::new(config));
        let hub = InMemoryMeshHub::new();
        let mac_id = NodeId::new_random();
        let host_id = NodeId::new_random();
        let macos = PlatformKind::Macos;
        let mesh = hub.add_node(mac_id, "mac", macos.clone(), CapabilitySet::new());
        let host = hub.add_node(host_id, "host", macos.clone(), CapabilitySet::new());
        let mut host_events = host.subscribe_events();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let bridge = KvmBridge::start(
            store,
            mesh,
            Arc::new(VirtualPlatform::new(macos.clone())),
            engine.clone(),
            engine,
            true,
            broadcast::channel(8).0,
            Arc::new(RwLock::new(HashMap::new())),
            shutdown_rx,
        )
        .await;

        let active_host = || *bridge.active_inbound_host.lock().unwrap();
        let incoming = |frame, via_udp| IncomingKvmFrame {
            from: host_id,
            frame,
            via_udp,
            received_mono_us: 0,
        };
        let prewake = KvmFrame::new(
            0,
            0,
            KvmOp::TelemetryAck {
                orig_trace_id: 0,
                handle_delay_us: 0,
                cursor_x: 0,
                cursor_y: 0,
                clamped_edge: 0,
                ok: true,
            },
        );
        let periodic = prewake.clone().with_flags(KVM_FLAG_KEEP_AWAKE);
        bridge
            .handle_incoming_kvm_frame(incoming(periodic.clone(), true), &macos)
            .await;
        assert_eq!(active_host(), None);
        bridge
            .handle_incoming_kvm_frame(incoming(prewake, true), &macos)
            .await;
        let activity = active_host();
        assert_eq!(activity.map(|(host, _)| host), Some(host_id));

        for op in [
            KvmOp::ResetAllInputs {
                reason: ResetReason::FocusSwitch,
            },
            KvmOp::LeaveScreen {
                edge: ScreenEdge::Right,
                pos_norm: 32768,
            },
        ] {
            bridge
                .handle_incoming_kvm_frame(incoming(KvmFrame::new(0, 0, op), false), &macos)
                .await;
            assert_eq!(active_host(), activity);
        }

        let event = tokio::time::timeout(Duration::from_secs(2), host_events.recv())
            .await
            .expect("macOS keep-awake pulse")
            .unwrap();
        let MeshEvent::KvmFrame(pulse) = event else {
            panic!("expected a KVM frame");
        };
        assert_eq!(pulse.from, mac_id);
        assert!(pulse.via_udp);
        assert_eq!(pulse.frame.kvm_flags, KVM_FLAG_KEEP_AWAKE);
        assert_eq!(pulse.frame.op, periodic.op);

        bridge
            .handle_incoming_kvm_frame(incoming(periodic, true), &macos)
            .await;
        assert_eq!(active_host(), activity);
        shutdown_tx.send(true).unwrap();
    }

    fn display(index: u32, x: i32, y: i32, width: u32, height: u32) -> DisplayInfo {
        DisplayInfo {
            index,
            name: format!("Display {index}"),
            x,
            y,
            width,
            height,
            logical_width: width,
            logical_height: height,
            scale_factor: 1.0,
            is_primary: index == 0,
        }
    }

    #[test]
    fn clamped_edge_tracks_macos_logical_resolution() {
        let mut screen = display(0, 0, 0, 2816, 1762);
        screen.logical_width = 1408;
        screen.logical_height = 881;
        screen.scale_factor = 2.0;
        let mac = PlatformKind::Macos;
        assert_eq!(
            detect_clamped_edge(std::slice::from_ref(&screen), &mac, 1407, 837),
            2
        );
        assert_eq!(
            detect_clamped_edge(std::slice::from_ref(&screen), &mac, 1406, 837),
            0
        );

        screen = display(0, 0, 0, 2560, 1440);
        assert_eq!(
            detect_clamped_edge(std::slice::from_ref(&screen), &mac, 1870, 837),
            0
        );
        assert_eq!(
            detect_clamped_edge(std::slice::from_ref(&screen), &mac, 2559, 837),
            2
        );

        screen.logical_width = 1600;
        screen.logical_height = 900;
        screen.scale_factor = 2.0;
        let screens = [screen];
        assert_eq!(detect_clamped_edge(&screens, &mac, 1599, 837), 2);
        assert_eq!(detect_clamped_edge(&screens, &mac, 1598, 837), 0);
        assert_eq!(detect_clamped_edge(&screens, &mac, 800, 899), 4);
        assert_eq!(
            detect_clamped_edge(&screens, &PlatformKind::Windows, 1599, 837),
            0
        );
    }

    #[test]
    fn clamped_edge_skips_only_the_shared_part_of_display_seams() {
        let mut screens = [
            display(0, 0, 0, 2560, 1440),
            display(1, 2560, -69, 1920, 1080),
        ];
        let windows = PlatformKind::Windows;
        for (x, y, edge) in [
            (2559, 500, 0),
            (2560, 500, 0),
            (0, 500, 1),
            (4479, 500, 2),
            (2559, 1100, 2),
            (2560, -20, 1),
            (3000, -69, 3),
            (3000, 1010, 4),
            (4480, 500, 2),
            (4489, 500, 0),
        ] {
            assert_eq!(
                detect_clamped_edge(&screens, &windows, x, y),
                edge,
                "({x}, {y})"
            );
        }

        // A small gap still counts as an adjacent seam.
        screens[1].x += EDGE_SNAP_TOLERANCE_PX;
        assert_eq!(detect_clamped_edge(&screens, &windows, 2559, 500), 0);
        assert_eq!(detect_clamped_edge(&screens, &windows, 2561, 500), 0);
        screens[1].x += 1;
        assert_eq!(detect_clamped_edge(&screens, &windows, 2559, 500), 2);
    }

    #[test]
    fn clamped_edge_skips_vertical_display_seams() {
        let screens = [
            display(0, 0, 0, 1600, 900),
            display(1, -400, -600, 1200, 600),
        ];
        let mac = PlatformKind::Macos;
        assert_eq!(detect_clamped_edge(&screens, &mac, 500, -1), 0);
        assert_eq!(detect_clamped_edge(&screens, &mac, 500, 0), 0);
        assert_eq!(detect_clamped_edge(&screens, &mac, 900, 0), 3);
        assert_eq!(detect_clamped_edge(&screens, &mac, -200, -1), 4);
    }
}
