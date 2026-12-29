//! Phase 2 end-to-end KVM bridge integration tests over `InMemoryMeshHub` + `VirtualPlatform`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tempfile::TempDir;
use tokio::sync::mpsc;

use lanx_core::LanxEngine;
use lanx_kvm::ScreenOwner;
use lanx_proto::caps::CapabilitySet;
use lanx_proto::hid::{key, ModifierMask, HID_PAGE_KEYBOARD};
use lanx_proto::kvm_capture::{
    now_mono_us, AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, KvmGateMode, PanicReason,
};
use lanx_proto::mock::{InMemoryMeshHub, VirtualPlatform};
use lanx_proto::rpc::{
    ClipboardFormat, ClipboardPayload, DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult,
    GatewayEvent, InputInjectStep, KvmFocusRequest, PatchConfigRequest, ScreenshotData,
    TailInputEventsRequest, TelemetryEventKind,
};
use lanx_proto::wire::{msg_type, KvmFrame, KvmOp, ResetReason, ScreenEdge};
use lanx_proto::{
    EngineControl, LanxConfig, LanxError, MeshEvent, MeshTransport, NodeId, PlatformAdapter,
    PlatformKind, ScreenRect, TraceId,
};

struct RecordingCaptureGuard {
    stopped: Arc<AtomicBool>,
}

impl KvmCaptureGuard for RecordingCaptureGuard {
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

/// Wrapper around `VirtualPlatform` that exposes the `start_kvm_capture` channel and records
/// `set_cursor_captured` + `warp_cursor` calls for deterministic end-to-end KVM bridge tests.
struct CapturingTestPlatform {
    inner: VirtualPlatform,
    capture_tx: Mutex<Option<mpsc::UnboundedSender<CapturedInputEvent>>>,
    capture_stopped: Arc<AtomicBool>,
    cursor_captured_history: Mutex<Vec<bool>>,
    cursor_warps: Mutex<Vec<(i32, i32)>>,
    info_calls: AtomicUsize,
    display_calls: AtomicUsize,
}

impl CapturingTestPlatform {
    fn new(platform: PlatformKind) -> Self {
        Self {
            inner: VirtualPlatform::new(platform),
            capture_tx: Mutex::new(None),
            capture_stopped: Arc::new(AtomicBool::new(false)),
            cursor_captured_history: Mutex::new(Vec::new()),
            cursor_warps: Mutex::new(Vec::new()),
            info_calls: AtomicUsize::new(0),
            display_calls: AtomicUsize::new(0),
        }
    }

    fn emit_captured(&self, ev: CapturedInputEvent) {
        let tx = self
            .capture_tx
            .lock()
            .expect("capture_tx lock")
            .clone()
            .expect("start_kvm_capture should have been called");
        tx.send(ev).expect("send captured event");
    }

    fn cursor_captured_history(&self) -> Vec<bool> {
        self.cursor_captured_history
            .lock()
            .expect("cursor_captured_history lock")
            .clone()
    }

    fn cursor_warps(&self) -> Vec<(i32, i32)> {
        self.cursor_warps.lock().expect("cursor_warps lock").clone()
    }

    fn recorded_kvm_ops(&self) -> Vec<KvmOp> {
        self.inner.recorded_kvm_ops()
    }

    fn cursor_position(&self) -> (i32, i32) {
        self.inner.cursor_position()
    }
}

#[async_trait]
impl PlatformAdapter for CapturingTestPlatform {
    fn platform_kind(&self) -> PlatformKind {
        self.inner.platform_kind()
    }

    async fn device_info(
        &self,
        node_id: NodeId,
        device_name: &str,
        app_version: &str,
    ) -> Result<DeviceInfoSnapshot, LanxError> {
        let info = self
            .inner
            .device_info(node_id, device_name, app_version)
            .await;
        self.info_calls.fetch_add(1, Ordering::SeqCst);
        info
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        let displays = self.inner.displays().await;
        self.display_calls.fetch_add(1, Ordering::SeqCst);
        displays
    }

    async fn clipboard_get(
        &self,
        preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        self.inner.clipboard_get(preferred_format).await
    }

    async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError> {
        self.inner.clipboard_set(payload).await
    }

    async fn screenshot(
        &self,
        display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        self.inner.screenshot(display_index, max_width).await
    }

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        self.inner.exec_cmd(req).await
    }

    async fn inject_input_steps(
        &self,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError> {
        self.inner.inject_input_steps(steps).await
    }

    async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        self.inner.inject_kvm_op(op).await
    }

    fn start_kvm_capture(
        &self,
        _gate: Arc<AtomicKvmGate>,
        event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ) -> Result<Box<dyn KvmCaptureGuard>, LanxError> {
        *self.capture_tx.lock().expect("capture_tx lock") = Some(event_tx);
        Ok(Box::new(RecordingCaptureGuard {
            stopped: Arc::clone(&self.capture_stopped),
        }))
    }

    fn warp_cursor(&self, x: i32, y: i32) -> Result<(), LanxError> {
        self.cursor_warps
            .lock()
            .expect("cursor_warps lock")
            .push((x, y));
        Ok(())
    }

    fn set_cursor_captured(&self, captured: bool) -> Result<(), LanxError> {
        self.cursor_captured_history
            .lock()
            .expect("cursor_captured_history lock")
            .push(captured);
        Ok(())
    }
}

async fn setup_two_node_kvm() -> (
    TempDir,
    Arc<InMemoryMeshHub>,
    NodeId,
    NodeId,
    Arc<LanxEngine>,
    Arc<LanxEngine>,
    Arc<CapturingTestPlatform>,
    Arc<CapturingTestPlatform>,
) {
    let tmp = TempDir::new().expect("tempdir");
    let hub = InMemoryMeshHub::new();

    let win_id = NodeId::new_random();
    let mac_id = NodeId::new_random();
    let caps = CapabilitySet::phase1_defaults(true, true);

    let win_mesh = hub.add_node(win_id, "win-host", PlatformKind::Windows, caps.clone());
    let mac_mesh = hub.add_node(mac_id, "macbook-pro", PlatformKind::Macos, caps);

    let win_plat = Arc::new(CapturingTestPlatform::new(PlatformKind::Windows));
    let mac_plat = Arc::new(CapturingTestPlatform::new(PlatformKind::Macos));

    let mut win_cfg = LanxConfig::initialized();
    win_cfg.node.device_name = "win-host".to_string();
    win_cfg.clipboard.auto_sync = false;
    win_cfg.kvm.enabled = true;
    win_cfg.kvm.edge_dwell_ms = 35;
    win_cfg.kvm.corner_deadzone_px = 32;
    win_cfg.kvm.topology.screens = vec![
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

    let mut mac_cfg = LanxConfig::initialized();
    mac_cfg.node.device_name = "macbook-pro".to_string();
    mac_cfg.clipboard.auto_sync = false;
    mac_cfg.kvm.enabled = true;

    let win_engine = LanxEngine::start(
        tmp.path().join("win.toml"),
        win_cfg,
        win_mesh,
        Arc::clone(&win_plat) as Arc<dyn PlatformAdapter>,
    )
    .await
    .unwrap();

    let mac_engine = LanxEngine::start(
        tmp.path().join("mac.toml"),
        mac_cfg,
        mac_mesh,
        Arc::clone(&mac_plat) as Arc<dyn PlatformAdapter>,
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;
    (
        tmp, hub, win_id, mac_id, win_engine, mac_engine, win_plat, mac_plat,
    )
}

#[tokio::test]
async fn exact_node_id_neighbor_loses_focus_and_blocks_reentry_when_unavailable() {
    let tmp = TempDir::new().unwrap();
    let hub = InMemoryMeshHub::new();
    let local = NodeId::new_random();
    let peer = NodeId::new_random();
    let mesh = hub.add_node(local, "host", PlatformKind::Windows, CapabilitySet::new());
    let _remote = hub.add_node(peer, "tablet", PlatformKind::Android, CapabilitySet::new());
    let platform = Arc::new(CapturingTestPlatform::new(PlatformKind::Windows));
    let mut cfg = LanxConfig::initialized();
    cfg.kvm.edge_dwell_ms = 0;
    cfg.kvm
        .topology
        .neighbors
        .insert("bottom".into(), peer.to_string());
    let host = LanxEngine::start(tmp.path().join("host.toml"), cfg, mesh, platform.clone())
        .await
        .unwrap();
    let bridge = host.kvm_bridge();
    let push_bottom = || CapturedInputEvent::MouseMoveRel {
        dx: 0,
        dy: 8,
        abs_x: 960,
        abs_y: 1439,
        mono_us: now_mono_us(),
    };
    let policy = |enabled: bool, kvm_enabled: bool| PatchConfigRequest {
        device: "self".into(),
        dry_run: false,
        patch: serde_json::json!({
            "peers": { (peer.to_string()): { "enabled": enabled, "kvm_enabled": kvm_enabled } }
        }),
    };

    for disabled in [Some(policy(false, true)), Some(policy(true, false)), None] {
        host.patch_config(policy(true, true)).await.unwrap();
        let mut events = host.subscribe_gateway_events();
        platform.emit_captured(push_bottom());
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let GatewayEvent::KvmFocusChanged { active_target } =
                    events.recv().await.unwrap()
                {
                    assert_eq!(active_target, peer.to_string());
                    break;
                }
            }
        })
        .await
        .expect("connected peer should accept the bottom edge crossing");
        assert!(host.kvm_gate().is_remote());
        assert_eq!(platform.cursor_captured_history().last(), Some(&true));

        if let Some(patch) = disabled {
            host.patch_config(patch).await.unwrap();
        } else {
            hub.remove_node(peer);
            // A refresh can observe the disconnect before the event loop does.
            bridge.refresh_topology_peers_only().await;
        }
        let kvm = bridge.kvm_engine();
        assert!(kvm
            .resolved_screens()
            .iter()
            .all(|s| s.owner == ScreenOwner::Local));
        assert!(kvm.active_peer().is_none());
        assert_eq!(host.kvm().active_target(), "self");
        assert_eq!(platform.cursor_captured_history().last(), Some(&false));
        assert!(kvm.process_captured_event(local, push_bottom()).is_empty());
        assert_eq!(host.kvm_gate().mode(), KvmGateMode::Local);
    }
    host.shutdown();
}

#[tokio::test]
async fn display_watcher_updates_kvm_bounds_and_connected_peers() {
    let tmp = TempDir::new().unwrap();
    let hub = InMemoryMeshHub::new();
    let caps = CapabilitySet::phase1_defaults(false, true);
    let mac_id = NodeId::new_random();
    let mac_mesh = hub.add_node(mac_id, "mac", PlatformKind::Macos, caps.clone());
    let mac_platform = Arc::new(CapturingTestPlatform::new(PlatformKind::Macos));
    let built_in = DisplayInfo {
        index: 0,
        name: "Built-in".into(),
        x: 0,
        y: 0,
        width: 2816,
        height: 1762,
        logical_width: 1408,
        logical_height: 881,
        scale_factor: 2.0,
        is_primary: true,
    };
    mac_platform.inner.set_displays(vec![built_in.clone()]);

    let mut config = LanxConfig::initialized();
    config.kvm.enabled = true;
    config.clipboard.auto_sync = false;
    config.node.device_name = "mac".into();
    let mac_engine = LanxEngine::start(
        tmp.path().join("mac.toml"),
        config.clone(),
        mac_mesh.clone(),
        mac_platform.clone(),
    )
    .await
    .unwrap();

    // Observe an initial sample and a second poll with the same geometry.
    let startup_info_calls = mac_platform.info_calls.load(Ordering::SeqCst);
    let timeout = Duration::from_secs(5);
    tokio::time::timeout(timeout, async {
        while mac_platform.display_calls.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("repeated display polls");
    assert_eq!(
        mac_platform.info_calls.load(Ordering::SeqCst),
        startup_info_calls
    );

    let win_id = NodeId::new_random();
    let win_mesh = hub.add_node(win_id, "win", PlatformKind::Windows, caps);
    let mut win_wire = win_mesh.subscribe_events();
    let unsupported = hub.add_node(
        NodeId::new_random(),
        "legacy",
        PlatformKind::Linux,
        CapabilitySet::new(),
    );
    let mut unsupported_wire = unsupported.subscribe_events();
    config.node.device_name = "win".into();
    config
        .kvm
        .topology
        .neighbors
        .insert("left".into(), "mac".into());
    let win_platform = Arc::new(CapturingTestPlatform::new(PlatformKind::Windows));
    let win_engine = LanxEngine::start(
        tmp.path().join("win.toml"),
        config,
        win_mesh.clone(),
        win_platform.clone(),
    )
    .await
    .unwrap();
    let mut win_events = win_engine.subscribe_gateway_events();
    let mut mac_events = mac_engine.subscribe_gateway_events();
    let mut mac_wire = mac_mesh.subscribe_events();

    // Finish the Windows peer's startup query before counting metadata calls for display changes.
    tokio::time::timeout(timeout, async {
        loop {
            if let MeshEvent::ControlEnvelope(incoming) = win_wire.recv().await.unwrap() {
                if incoming.from == mac_id
                    && incoming.envelope.msg_type == msg_type::DEVICE_INFO
                    && incoming.envelope.reply_to.is_some()
                {
                    break;
                }
            }
        }
    })
    .await
    .expect("initial device info reply");

    // The adapter's returned coordinates are authoritative on EnterScreen on both desktops.
    for (sender, target, wire, platform) in [
        (&win_mesh, mac_id, &mut win_wire, &mac_platform),
        (&mac_mesh, win_id, &mut mac_wire, &win_platform),
    ] {
        let enter = KvmOp::EnterScreen {
            edge: ScreenEdge::Right,
            pos_norm: 32768,
            display_idx: 0,
            mods: 0,
        };
        sender
            .send_kvm(target, KvmFrame::new(1, 0, enter), false)
            .await
            .unwrap();
        let cursor = tokio::time::timeout(timeout, async {
            loop {
                if let MeshEvent::KvmFrame(incoming) = wire.recv().await.unwrap() {
                    if let KvmOp::TelemetryAck {
                        orig_trace_id: 1,
                        cursor_x,
                        cursor_y,
                        ok: true,
                        ..
                    } = incoming.frame.op
                    {
                        assert_eq!(incoming.from, target);
                        break (cursor_x, cursor_y);
                    }
                }
            }
        })
        .await
        .expect("EnterScreen telemetry");
        assert_eq!(cursor, platform.cursor_position());
        assert!(platform.cursor_warps().is_empty());
    }

    let lodpi = DisplayInfo {
        name: "TestDisplay-1".into(),
        width: 2560,
        height: 1440,
        logical_width: 2560,
        logical_height: 1440,
        scale_factor: 1.0,
        ..built_in
    };
    let hidpi = DisplayInfo {
        logical_width: 1600,
        logical_height: 900,
        scale_factor: 2.0,
        ..lodpi.clone()
    };

    for (trace, display, cursor_x, edge) in [(2, lodpi, 1870, 0), (3, hidpi, 1599, 2)] {
        let info_calls_before_change = mac_platform.info_calls.load(Ordering::SeqCst);
        mac_platform.inner.set_displays(vec![display.clone()]);
        let want = [display.clone()];

        let info = tokio::time::timeout(timeout, async {
            loop {
                if let MeshEvent::ControlEnvelope(incoming) = win_wire.recv().await.unwrap() {
                    let env = incoming.envelope;
                    if incoming.from == mac_id
                        && env.msg_type == msg_type::DEVICE_INFO
                        && !env.is_request()
                        && env.reply_to.is_none()
                    {
                        break env.decode_payload::<DeviceInfoSnapshot>().unwrap();
                    }
                }
            }
        })
        .await
        .expect("display change notification");
        assert_eq!(info.displays, want);
        assert_eq!(
            mac_platform.info_calls.load(Ordering::SeqCst),
            info_calls_before_change + 1
        );
        while let Ok(event) = unsupported_wire.try_recv() {
            assert!(!matches!(event, MeshEvent::ControlEnvelope(incoming)
                if incoming.envelope.msg_type == msg_type::DEVICE_INFO));
        }

        for (events, is_self) in [(&mut mac_events, true), (&mut win_events, false)] {
            tokio::time::timeout(timeout, async {
                loop {
                    if let GatewayEvent::PeerUpdated(peer) = events.recv().await.unwrap() {
                        if peer.node_id == mac_id && peer.displays == want {
                            assert_eq!(peer.is_self, is_self);
                            break;
                        }
                    }
                }
            })
            .await
            .expect("updated display summary");
        }

        for (engine, owner) in [
            (&mac_engine, ScreenOwner::Local),
            (&win_engine, ScreenOwner::Remote(mac_id)),
        ] {
            let screens = engine.kvm_bridge().kvm_engine().resolved_screens();
            let screen = screens.iter().find(|screen| screen.owner == owner).unwrap();
            assert_eq!(
                (screen.width, screen.height),
                (display.logical_width, display.logical_height)
            );
        }

        let movement = KvmOp::MouseMoveAbs {
            norm_x: cursor_x,
            norm_y: 837,
            display_idx: 0,
        };
        win_mesh
            .send_kvm(mac_id, KvmFrame::new(trace, 0, movement), true)
            .await
            .unwrap();
        tokio::time::timeout(timeout, async {
            loop {
                if let MeshEvent::KvmFrame(incoming) = win_wire.recv().await.unwrap() {
                    if let KvmOp::TelemetryAck {
                        orig_trace_id,
                        cursor_x: x,
                        clamped_edge,
                        ok,
                        ..
                    } = incoming.frame.op
                    {
                        if orig_trace_id == trace {
                            assert!(ok);
                            assert_eq!((x, clamped_edge), (i32::from(cursor_x), edge));
                            break;
                        }
                    }
                }
            }
        })
        .await
        .expect("display geometry reflected in KVM telemetry");
    }

    win_engine.shutdown();
    mac_engine.shutdown();
}

#[tokio::test]
async fn end_to_end_two_node_kvm_bridge_routes_mouse_and_ctrl_c_with_telemetry_ack() {
    let (_tmp, _hub, _win_id, mac_id, win_engine, mac_engine, win_plat, mac_plat) =
        setup_two_node_kvm().await;

    let mut gw_rx = win_engine.subscribe_gateway_events();

    // 1. Cross right edge of 2560x1440 host monitor at midpoint y=720 (respecting 35ms dwell)
    //    to enter macOS peer via 2D topology!
    win_plat.emit_captured(CapturedInputEvent::MouseMoveRel {
        dx: 6,
        dy: 0,
        abs_x: 2559,
        abs_y: 720,
        mono_us: 1_000_000,
    });
    win_plat.emit_captured(CapturedInputEvent::MouseMoveRel {
        dx: 6,
        dy: 0,
        abs_x: 2559,
        abs_y: 720,
        mono_us: 1_040_000,
    });

    // Wait for GatewayEvent::KvmFocusChanged to mac_id.
    let mut focus_changed_to_mac = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Ok(GatewayEvent::KvmFocusChanged { active_target })) =
            tokio::time::timeout(Duration::from_millis(100), gw_rx.recv()).await
        {
            if active_target == mac_id.to_string() {
                focus_changed_to_mac = true;
                break;
            }
        }
    }
    assert!(
        focus_changed_to_mac,
        "expected KvmFocusChanged to macOS peer"
    );
    assert!(win_engine.kvm_gate().is_remote());
    assert!(win_plat.cursor_captured_history().contains(&true));

    // EnterScreen is handled by the platform injection path.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !mac_plat
            .recorded_kvm_ops()
            .iter()
            .any(|op| matches!(op, KvmOp::EnterScreen { .. }))
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("remote macOS should receive EnterScreen");
    assert!(mac_plat.cursor_warps().is_empty());

    // 2. Route captured MouseMoveRel + Ctrl+C across InMemoryMeshHub to remote macOS node!
    let cursor_before = mac_plat.cursor_position();
    win_plat.emit_captured(CapturedInputEvent::MouseMoveRel {
        dx: 16,
        dy: -8,
        abs_x: 1280,
        abs_y: 720,
        mono_us: 1_100_000,
    });
    win_plat.emit_captured(CapturedInputEvent::Key {
        usage_page: HID_PAGE_KEYBOARD,
        usage_id: key::C,
        pressed: true,
        modifiers: ModifierMask::LCTRL,
        mono_us: 1_105_000,
    });
    win_plat.emit_captured(CapturedInputEvent::Key {
        usage_page: HID_PAGE_KEYBOARD,
        usage_id: key::C,
        pressed: false,
        modifiers: ModifierMask::NONE,
        mono_us: 1_110_000,
    });

    // Wait for remote VirtualPlatform injection + TelemetryAck round-trip correlation.
    let mut correlated_move = None;
    let mut correlated_key = None;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let tel = win_engine
            .tail_input_events(TailInputEventsRequest {
                source_device: "self".to_string(),
                target_device: Some("macbook-pro".to_string()),
                wait_ms: 0,
                since_seq: None,
                max_events: 100,
                kinds: Vec::new(),
            })
            .await
            .unwrap();

        correlated_move = tel
            .events
            .iter()
            .find(|e| e.kind == TelemetryEventKind::MouseMove && e.remote_inject.ack_received)
            .cloned();
        correlated_key = tel
            .events
            .iter()
            .find(|e| e.kind == TelemetryEventKind::Key && e.remote_inject.ack_received)
            .cloned();
        if correlated_move.is_some() && correlated_key.is_some() {
            break;
        }
    }

    let mv = correlated_move.expect("expected correlated MouseMove TelemetryAck");
    assert!(mv.remote_inject.ack_received);
    assert!(mv.remote_inject.ok);
    assert!(mv.remote_inject.one_way_est_us.is_some());
    let after = mv
        .remote_inject
        .cursor_after
        .expect("expected cursor_after from remote VirtualPlatform");
    assert_ne!(
        (after[0], after[1]),
        cursor_before,
        "remote cursor should have moved"
    );

    let key_rec = correlated_key.expect("expected correlated Key TelemetryAck");
    assert_eq!(
        key_rec.transform.matched_hotkey_rule.as_deref(),
        Some("win_ctrl_c_to_mac_cmd_c")
    );
    assert!(ModifierMask::from_bits(key_rec.transform.mods_out.unwrap()).has_meta());

    // Verify remote macOS VirtualPlatform received EnterScreen, MouseMoveRel, and remapped Cmd+C!
    let ops = mac_plat.recorded_kvm_ops();
    assert!(ops.iter().any(|op| matches!(op, KvmOp::EnterScreen { .. })));
    assert!(ops
        .iter()
        .any(|op| matches!(op, KvmOp::MouseMoveRel { dx, dy, .. } if *dx > 0 && *dy < 0)));
    assert!(ops.iter().any(|op| matches!(
        op,
        KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::C,
            down: true,
            mods
        } if ModifierMask::from_bits(*mods).has_meta()
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::C,
            down: false,
            ..
        }
    )));

    win_engine.shutdown();
    mac_engine.shutdown();
}

#[tokio::test]
async fn set_kvm_focus_and_peer_disconnect_release_stuck_modifiers_and_restore_local_control() {
    let (_tmp, hub, _win_id, mac_id, win_engine, mac_engine, win_plat, mac_plat) =
        setup_two_node_kvm().await;

    // 1. Switch focus programmatically via EngineControl::set_kvm_focus (Web UI / MCP path).
    let focus_resp = win_engine
        .set_kvm_focus(KvmFocusRequest {
            target_device: "macbook-pro".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(focus_resp.active_target, mac_id.to_string());
    assert!(win_engine.kvm_gate().is_remote());

    // Hold Shift + LeftButton on remote peer.
    win_plat.emit_captured(CapturedInputEvent::Key {
        usage_page: HID_PAGE_KEYBOARD,
        usage_id: key::LEFT_SHIFT,
        pressed: true,
        modifiers: ModifierMask::LSHIFT,
        mono_us: now_mono_us(),
    });
    win_plat.emit_captured(CapturedInputEvent::MouseButton {
        button: 1,
        pressed: true,
        mono_us: now_mono_us(),
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Switch focus back to "self" via set_kvm_focus -> must send synthetic Shift up, LeftButton up,
    // ResetAllInputs, and LeaveScreen to remote peer!
    let back_resp = win_engine
        .set_kvm_focus(KvmFocusRequest {
            target_device: "self".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(back_resp.active_target, "self");
    assert_eq!(win_engine.kvm_gate().mode(), KvmGateMode::Local);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let ops = mac_plat.recorded_kvm_ops();
    assert!(ops.contains(&KvmOp::KeyEvent {
        hid_page: HID_PAGE_KEYBOARD,
        hid_usage: key::LEFT_SHIFT,
        down: false,
        mods: 0,
    }));
    assert!(ops.contains(&KvmOp::MouseButton {
        button: 1,
        down: false,
        mods: 0,
    }));
    assert!(ops.contains(&KvmOp::ResetAllInputs {
        reason: ResetReason::FocusSwitch,
    }));
    assert!(ops.iter().any(|op| matches!(op, KvmOp::LeaveScreen { .. })));

    // 2. Focus macOS again, hold Shift + LeftButton, then abruptly disconnect macOS peer!
    win_engine
        .set_kvm_focus(KvmFocusRequest {
            target_device: "macbook-pro".to_string(),
        })
        .await
        .unwrap();
    assert!(win_engine.kvm_gate().is_remote());

    win_plat.emit_captured(CapturedInputEvent::Key {
        usage_page: HID_PAGE_KEYBOARD,
        usage_id: key::LEFT_SHIFT,
        pressed: true,
        modifiers: ModifierMask::LSHIFT,
        mono_us: now_mono_us(),
    });
    win_plat.emit_captured(CapturedInputEvent::MouseButton {
        button: 1,
        pressed: true,
        mono_us: now_mono_us(),
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut gw_rx = win_engine.subscribe_gateway_events();
    hub.remove_node(mac_id);

    // Host must immediately reclaim Local gate with PanicReason::PeerDisconnected,
    // unlock cursor capture, reset focus to "self", and broadcast KvmFocusChanged!
    let mut restored_event = false;
    for _ in 0..25 {
        if let Ok(Ok(GatewayEvent::KvmFocusChanged { active_target })) =
            tokio::time::timeout(Duration::from_millis(40), gw_rx.recv()).await
        {
            if active_target == "self" {
                restored_event = true;
                break;
            }
        }
    }
    assert!(
        restored_event,
        "expected KvmFocusChanged(self) after peer disconnect"
    );
    assert_eq!(win_engine.kvm_gate().mode(), KvmGateMode::Local);
    assert_eq!(
        win_engine.kvm_gate().last_panic_reason(),
        PanicReason::PeerDisconnected
    );
    assert_eq!(win_engine.kvm().active_target(), "self");
    assert_eq!(win_plat.cursor_captured_history().last(), Some(&false));

    win_engine.shutdown();
    mac_engine.shutdown();
}
