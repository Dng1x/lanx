use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::caps::CapabilitySet;
use crate::config::LanxConfig;
use crate::hid;
use crate::id::{NodeId, PlatformKind, TraceId, TransferId};
use crate::rpc::{
    self, AudioPeerStreamState, CaptureTelemetry, ClipboardAction, ClipboardApiFormat,
    ClipboardFormat, ClipboardPayload, ClipboardRequest, ClipboardResponse, DeviceInfoSnapshot,
    DeviceSummary, DisplayInfo, ExecRequest, ExecResult, GatewayEvent, GetConfigRequest,
    GetConfigResponse, HealthResponse, InputInjectOp, InputInjectRequest, InputInjectResponse,
    InputInjectStep, InputTelemetryRecord, KvmFocusRequest, KvmFocusResponse, ListDevicesRequest,
    ListDevicesResponse, PatchConfigRequest, PatchConfigResponse, PeerStatus, PermissionsStatus,
    RemoteInjectTelemetry, ScreenshotData, ScreenshotRequest, SendFileRequest, SendFileResponse,
    TailInputEventsRequest, TailInputEventsResponse, TelemetryEventKind, TelemetrySummary,
    TransferDirection, TransferProgress, TransferStatus, TransformTelemetry,
};
use crate::traits::{
    BulkStream, EngineControl, IncomingEnvelope, IncomingKvmFrame, LanxError, MeshEvent,
    MeshTransport, PeerConnectionInfo, PlatformAdapter,
};
use crate::wire::{BulkRecord, Envelope, KvmFrame, KvmOp};

// ---------------------------------------------------------------------------
// Synthetic PNG helper (pure Rust via `png` crate)
// ---------------------------------------------------------------------------

/// Generates a valid RGBA PNG image in memory for virtual platforms & tests.
pub fn generate_synthetic_png(width: u32, height: u32) -> Vec<u8> {
    let w = width.max(1);
    let h = height.max(1);
    let mut buf = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut buf, w, h);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("valid PNG header");
        let mut data = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                data[idx] = (x % 256) as u8;
                data[idx + 1] = (y % 256) as u8;
                data[idx + 2] = 0x42;
                data[idx + 3] = 0xFF;
            }
        }
        writer.write_image_data(&data).expect("valid PNG pixels");
    }
    buf
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// InMemoryMeshHub & InMemoryMesh (MeshTransport mock)
// ---------------------------------------------------------------------------

struct InMemoryBulkStream {
    tx: mpsc::Sender<BulkRecord>,
    rx: mpsc::Receiver<BulkRecord>,
    corrupt_next_chunk: Arc<AtomicBool>,
}

#[async_trait]
impl BulkStream for InMemoryBulkStream {
    async fn send_record(&mut self, record: &BulkRecord) -> Result<(), LanxError> {
        let mut rec = record.clone();
        if let BulkRecord::FileChunk { data, .. } = &mut rec {
            if !data.is_empty() && self.corrupt_next_chunk.swap(false, Ordering::SeqCst) {
                data[0] ^= 0xFF;
            }
        }
        self.tx
            .send(rec)
            .await
            .map_err(|_| LanxError::Disconnected("in-memory bulk stream closed".to_string()))
    }

    async fn recv_record(&mut self) -> Result<Option<BulkRecord>, LanxError> {
        Ok(self.rx.recv().await)
    }

    async fn close(&mut self) -> Result<(), LanxError> {
        Ok(())
    }
}

struct HubPeerSlot {
    node_id: NodeId,
    device_name: String,
    platform: PlatformKind,
    os_version: String,
    app_version: String,
    caps: CapabilitySet,
    events_tx: broadcast::Sender<MeshEvent>,
    pending_tickets: HashMap<[u8; 32], oneshot::Sender<Box<dyn BulkStream>>>,
}

/// Shared in-memory LAN switch coordinating multiple `InMemoryMesh` peers in unit tests.
#[derive(Default)]
pub struct InMemoryMeshHub {
    peers: RwLock<HashMap<NodeId, HubPeerSlot>>,
    corrupt_next_bulk_chunk: Arc<AtomicBool>,
}

impl InMemoryMeshHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Fault-injection hook: flips a byte in the next `FileChunk` transmitted over any Bulk stream.
    pub fn set_corrupt_next_bulk_chunk(&self, enable: bool) {
        self.corrupt_next_bulk_chunk.store(enable, Ordering::SeqCst);
    }

    /// Adds a simulated node to the hub and connects it to all existing peers with negotiated caps.
    pub fn add_node(
        self: &Arc<Self>,
        node_id: NodeId,
        device_name: impl Into<String>,
        platform: PlatformKind,
        caps: CapabilitySet,
    ) -> Arc<InMemoryMesh> {
        self.add_node_with_versions(node_id, device_name, platform, "mock-os 1.0", "0.1.0", caps)
    }

    pub fn add_node_with_versions(
        self: &Arc<Self>,
        node_id: NodeId,
        device_name: impl Into<String>,
        platform: PlatformKind,
        os_version: impl Into<String>,
        app_version: impl Into<String>,
        caps: CapabilitySet,
    ) -> Arc<InMemoryMesh> {
        let (events_tx, _) = broadcast::channel(512);
        let device_name = device_name.into();
        let os_version = os_version.into();
        let app_version = app_version.into();

        let new_slot = HubPeerSlot {
            node_id,
            device_name: device_name.clone(),
            platform: platform.clone(),
            os_version: os_version.clone(),
            app_version: app_version.clone(),
            caps: caps.clone(),
            events_tx: events_tx.clone(),
            pending_tickets: HashMap::new(),
        };

        let mut guard = self.peers.write().expect("hub lock");
        // Notify existing peers about the newcomer and vice versa.
        for existing in guard.values() {
            let negotiated = existing.caps.intersect(&caps);
            let _ = existing
                .events_tx
                .send(MeshEvent::PeerConnected(PeerConnectionInfo {
                    node_id,
                    device_name: device_name.clone(),
                    platform: platform.clone(),
                    os_version: os_version.clone(),
                    app_version: app_version.clone(),
                    addrs: vec!["127.0.0.1:52690".to_string()],
                    rtt_us: Some(250),
                    udp_fastpath_active: true,
                    negotiated_caps: negotiated.clone(),
                    status: PeerStatus::Connected,
                }));
            let _ = events_tx.send(MeshEvent::PeerConnected(PeerConnectionInfo {
                node_id: existing.node_id,
                device_name: existing.device_name.clone(),
                platform: existing.platform.clone(),
                os_version: existing.os_version.clone(),
                app_version: existing.app_version.clone(),
                addrs: vec!["127.0.0.1:52690".to_string()],
                rtt_us: Some(250),
                udp_fastpath_active: true,
                negotiated_caps: existing.caps.intersect(&caps),
                status: PeerStatus::Connected,
            }));
        }
        guard.insert(node_id, new_slot);
        drop(guard);

        Arc::new(InMemoryMesh {
            node_id,
            hub: Arc::clone(self),
            events_tx,
        })
    }

    /// Removes a node and notifies remaining peers with `MeshEvent::PeerDisconnected`.
    pub fn remove_node(&self, node_id: NodeId) {
        let mut guard = self.peers.write().expect("hub lock");
        guard.remove(&node_id);
        for peer in guard.values() {
            let _ = peer.events_tx.send(MeshEvent::PeerDisconnected(node_id));
        }
    }
}

/// In-memory `MeshTransport` node backed by `InMemoryMeshHub`.
pub struct InMemoryMesh {
    node_id: NodeId,
    hub: Arc<InMemoryMeshHub>,
    events_tx: broadcast::Sender<MeshEvent>,
}

#[async_trait]
impl MeshTransport for InMemoryMesh {
    fn local_node_id(&self) -> NodeId {
        self.node_id
    }

    fn local_capabilities(&self) -> CapabilitySet {
        self.hub
            .peers
            .read()
            .expect("hub lock")
            .get(&self.node_id)
            .map(|p| p.caps.clone())
            .unwrap_or_default()
    }

    fn local_addrs(&self) -> Vec<String> {
        vec!["127.0.0.1:52690".to_string()]
    }

    async fn connected_peers(&self) -> Vec<PeerConnectionInfo> {
        let guard = self.hub.peers.read().expect("hub lock");
        let local_caps = guard
            .get(&self.node_id)
            .map(|p| p.caps.clone())
            .unwrap_or_default();

        guard
            .values()
            .filter(|p| p.node_id != self.node_id)
            .map(|p| PeerConnectionInfo {
                node_id: p.node_id,
                device_name: p.device_name.clone(),
                platform: p.platform.clone(),
                os_version: p.os_version.clone(),
                app_version: p.app_version.clone(),
                addrs: vec!["127.0.0.1:52690".to_string()],
                rtt_us: Some(250),
                udp_fastpath_active: true,
                negotiated_caps: local_caps.intersect(&p.caps),
                status: PeerStatus::Connected,
            })
            .collect()
    }

    async fn peer_info(&self, peer: NodeId) -> Option<PeerConnectionInfo> {
        self.connected_peers()
            .await
            .into_iter()
            .find(|p| p.node_id == peer)
    }

    async fn send_control(&self, peer: NodeId, envelope: Envelope) -> Result<(), LanxError> {
        let target_tx = {
            let guard = self.hub.peers.read().expect("hub lock");
            guard.get(&peer).map(|p| p.events_tx.clone())
        };
        let Some(tx) = target_tx else {
            return Err(LanxError::Disconnected(format!("peer {peer} not connected")));
        };
        let _ = tx.send(MeshEvent::ControlEnvelope(IncomingEnvelope {
            from: self.node_id,
            envelope,
        }));
        Ok(())
    }

    async fn send_audio_frame(
        &self,
        peer: NodeId,
        frame: &crate::AudioFrame,
    ) -> Result<(), LanxError> {
        let peers = self.hub.peers.read().expect("hub lock");
        let target = peers
            .get(&peer)
            .ok_or_else(|| LanxError::Disconnected(peer.to_string()))?;
        let _ = target
            .events_tx
            .send(MeshEvent::AudioFrame(crate::IncomingAudioFrame {
                from: self.node_id,
                frame: frame.clone(),
                received_mono_us: now_epoch_ms().saturating_mul(1000),
            }));
        Ok(())
    }

    async fn send_kvm(
        &self,
        peer: NodeId,
        frame: KvmFrame,
        prefer_udp: bool,
    ) -> Result<(), LanxError> {
        let target_tx = {
            let guard = self.hub.peers.read().expect("hub lock");
            guard.get(&peer).map(|p| p.events_tx.clone())
        };
        let Some(tx) = target_tx else {
            return Err(LanxError::Disconnected(format!("peer {peer} not connected")));
        };
        let _ = tx.send(MeshEvent::KvmFrame(IncomingKvmFrame {
            from: self.node_id,
            frame,
            via_udp: prefer_udp,
            received_mono_us: now_epoch_ms().saturating_mul(1000),
        }));
        Ok(())
    }

    async fn register_bulk_ticket(
        &self,
        _peer: NodeId,
        ticket: [u8; 32],
        _timeout: Duration,
    ) -> Result<oneshot::Receiver<Box<dyn BulkStream>>, LanxError> {
        let (tx, rx) = oneshot::channel();
        let mut guard = self.hub.peers.write().expect("hub lock");
        let slot = guard
            .get_mut(&self.node_id)
            .ok_or_else(|| LanxError::Disconnected("local node removed".to_string()))?;
        slot.pending_tickets.insert(ticket, tx);
        Ok(rx)
    }

    async fn open_bulk_stream(
        &self,
        peer: NodeId,
        ticket: [u8; 32],
    ) -> Result<Box<dyn BulkStream>, LanxError> {
        let receiver_tx = {
            let mut guard = self.hub.peers.write().expect("hub lock");
            let slot = guard
                .get_mut(&peer)
                .ok_or_else(|| LanxError::Disconnected(format!("peer {peer} not connected")))?;
            slot.pending_tickets
                .remove(&ticket)
                .ok_or_else(|| LanxError::invalid_request("unknown or expired bulk ticket"))?
        };

        let (c2s_tx, c2s_rx) = mpsc::channel(32);
        let (s2c_tx, s2c_rx) = mpsc::channel(32);

        let sender_stream: Box<dyn BulkStream> = Box::new(InMemoryBulkStream {
            tx: c2s_tx,
            rx: s2c_rx,
            corrupt_next_chunk: Arc::clone(&self.hub.corrupt_next_bulk_chunk),
        });
        let receiver_stream: Box<dyn BulkStream> = Box::new(InMemoryBulkStream {
            tx: s2c_tx,
            rx: c2s_rx,
            corrupt_next_chunk: Arc::new(AtomicBool::new(false)),
        });

        receiver_tx
            .send(receiver_stream)
            .map_err(|_| LanxError::Disconnected("bulk ticket receiver dropped".to_string()))?;
        Ok(sender_stream)
    }

    async fn update_local_capabilities(&self, caps: CapabilitySet) -> Result<(), LanxError> {
        let mut guard = self.hub.peers.write().expect("hub lock");
        if let Some(slot) = guard.get_mut(&self.node_id) {
            slot.caps = caps;
        }
        Ok(())
    }

    async fn apply_network_config(&self, _config: &LanxConfig) -> Result<(), LanxError> {
        Ok(())
    }

    fn subscribe_events(&self) -> broadcast::Receiver<MeshEvent> {
        self.events_tx.subscribe()
    }
}

// ---------------------------------------------------------------------------
// VirtualPlatform (PlatformAdapter mock)
// ---------------------------------------------------------------------------

/// Stateful virtual OS platform adapter for headless tests and loopback multi-node simulation.
pub struct VirtualPlatform {
    audio_source:
        Option<Box<dyn Fn(crate::AudioCaptureOptions) -> crate::AudioCaptureStart + Send + Sync>>,
    platform: PlatformKind,
    os_version: String,
    displays: RwLock<Vec<DisplayInfo>>,
    permissions: RwLock<PermissionsStatus>,
    clipboard: Mutex<ClipboardPayload>,
    cursor: Mutex<(i32, i32)>,
    injected_steps: Mutex<Vec<InputInjectStep>>,
    injected_kvm_ops: Mutex<Vec<KvmOp>>,
    next_trace_id: AtomicU32,
    user_idle_duration: Mutex<Option<Duration>>,
    on_ac_power: Mutex<Option<bool>>,
    user_activity_declarations: Mutex<Vec<String>>,
    user_activity_clear_count: AtomicUsize,
}

impl VirtualPlatform {
    pub fn with_audio_source(
        mut self,
        source: impl Fn(crate::AudioCaptureOptions) -> crate::AudioCaptureStart + Send + Sync + 'static,
    ) -> Self {
        self.audio_source = Some(Box::new(source));
        self
    }

    pub fn new(platform: PlatformKind) -> Self {
        let (os_version, display, permissions) = match &platform {
            PlatformKind::Windows => (
                "Windows 11 24H2 (Virtual)".to_string(),
                DisplayInfo {
                    index: 0,
                    name: "DISPLAY1".to_string(),
                    width: 2560,
                    height: 1440,
                    logical_width: 2560,
                    logical_height: 1440,
                    scale_factor: 1.0,
                    x: 0,
                    y: 0,
                    is_primary: true,
                },
                PermissionsStatus::default(),
            ),
            PlatformKind::Macos => (
                "macOS 15.2 (Virtual)".to_string(),
                DisplayInfo {
                    index: 0,
                    name: "Built-in Retina Display".to_string(),
                    width: 2560,
                    height: 1600,
                    logical_width: 1280,
                    logical_height: 800,
                    scale_factor: 2.0,
                    x: 0,
                    y: 0,
                    is_primary: true,
                },
                PermissionsStatus {
                    accessibility: Some(true),
                    screen_recording: Some(true),
                    uhid_available: None,
                },
            ),
            PlatformKind::Android => (
                "Android 15 (Virtual uid 2000)".to_string(),
                DisplayInfo {
                    index: 0,
                    name: "Internal Display".to_string(),
                    width: 1080,
                    height: 2400,
                    logical_width: 412,
                    logical_height: 915,
                    scale_factor: 2.625,
                    x: 0,
                    y: 0,
                    is_primary: true,
                },
                PermissionsStatus {
                    accessibility: None,
                    screen_recording: Some(true),
                    uhid_available: Some(true),
                },
            ),
            _ => (
                "Linux (Virtual)".to_string(),
                DisplayInfo {
                    index: 0,
                    name: "HDMI-1".to_string(),
                    width: 1920,
                    height: 1080,
                    logical_width: 1920,
                    logical_height: 1080,
                    scale_factor: 1.0,
                    x: 0,
                    y: 0,
                    is_primary: true,
                },
                PermissionsStatus::default(),
            ),
        };

        Self {
            platform,
            os_version,
            displays: RwLock::new(vec![display]),
            permissions: RwLock::new(permissions),
            clipboard: Mutex::new(ClipboardPayload::from_text("")),
            cursor: Mutex::new((500, 500)),
            injected_steps: Mutex::new(Vec::new()),
            injected_kvm_ops: Mutex::new(Vec::new()),
            next_trace_id: AtomicU32::new(1),
            user_idle_duration: Mutex::new(None),
            on_ac_power: Mutex::new(None),
            user_activity_declarations: Mutex::new(Vec::new()),
            user_activity_clear_count: AtomicUsize::new(0),
            audio_source: None,
        }
    }

    pub fn set_user_idle_duration(&self, idle: Option<Duration>) {
        *self.user_idle_duration.lock().expect("idle duration lock") = idle;
    }

    pub fn set_on_ac_power(&self, on_ac: Option<bool>) {
        *self.on_ac_power.lock().expect("AC power lock") = on_ac;
    }

    pub fn user_activity_declarations(&self) -> Vec<String> {
        self.user_activity_declarations
            .lock()
            .expect("user activity lock")
            .clone()
    }

    pub fn clear_user_activity_declarations(&self) {
        self.user_activity_declarations
            .lock()
            .expect("user activity lock")
            .clear();
    }

    pub fn user_activity_clear_count(&self) -> usize {
        self.user_activity_clear_count.load(Ordering::Relaxed)
    }

    pub fn set_displays(&self, displays: Vec<DisplayInfo>) {
        *self.displays.write().expect("displays lock") = displays;
    }

    pub fn cursor_position(&self) -> (i32, i32) {
        *self.cursor.lock().expect("cursor lock")
    }

    pub fn recorded_steps(&self) -> Vec<InputInjectStep> {
        self.injected_steps.lock().expect("steps lock").clone()
    }

    pub fn recorded_kvm_ops(&self) -> Vec<KvmOp> {
        self.injected_kvm_ops.lock().expect("ops lock").clone()
    }
}

#[async_trait]
impl PlatformAdapter for VirtualPlatform {
    fn audio_capture_supported(&self) -> bool {
        self.audio_source.is_some()
    }

    async fn start_audio_capture(
        &self,
        opts: crate::AudioCaptureOptions,
    ) -> Result<crate::AudioCaptureStart, LanxError> {
        self.audio_source
            .as_ref()
            .map(|source| source(opts))
            .ok_or_else(|| LanxError::capability_unsupported(crate::cap::AUDIO_STREAM))
    }

    fn platform_kind(&self) -> PlatformKind {
        self.platform.clone()
    }

    async fn user_idle_duration(&self) -> Result<Option<Duration>, LanxError> {
        Ok(*self.user_idle_duration.lock().expect("idle duration lock"))
    }

    async fn is_on_ac_power(&self) -> Result<Option<bool>, LanxError> {
        Ok(*self.on_ac_power.lock().expect("AC power lock"))
    }

    async fn declare_user_activity(&self, reason: &str) -> Result<bool, LanxError> {
        self.user_activity_declarations
            .lock()
            .expect("user activity lock")
            .push(reason.to_owned());
        Ok(true)
    }

    async fn clear_user_activity(&self) -> Result<(), LanxError> {
        self.user_activity_clear_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn device_info(
        &self,
        node_id: NodeId,
        device_name: &str,
        app_version: &str,
    ) -> Result<DeviceInfoSnapshot, LanxError> {
        Ok(DeviceInfoSnapshot {
            node_id,
            device_name: device_name.to_string(),
            platform: self.platform.clone(),
            os_version: self.os_version.clone(),
            app_version: app_version.to_string(),
            displays: self.displays().await?,
            battery_percent: Some(92),
            local_ips: vec!["127.0.0.1".to_string()],
            permissions: self.permissions.read().expect("perms lock").clone(),
        })
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        Ok(self.displays.read().expect("displays lock").clone())
    }

    async fn clipboard_get(
        &self,
        _preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        Ok(self.clipboard.lock().expect("clipboard lock").clone())
    }

    async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError> {
        *self.clipboard.lock().expect("clipboard lock") = payload;
        Ok(())
    }

    async fn screenshot(
        &self,
        display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        let displays = self.displays.read().expect("displays lock");
        let disp = displays
            .iter()
            .find(|d| d.index == display_index)
            .or_else(|| displays.first())
            .cloned()
            .unwrap_or(DisplayInfo {
                index: 0,
                name: "Virtual".to_string(),
                width: 1280,
                height: 720,
                logical_width: 1280,
                logical_height: 720,
                scale_factor: 1.0,
                x: 0,
                y: 0,
                is_primary: true,
            });

        let (img_w, img_h) = if max_width > 0 && disp.width > max_width {
            let scale = max_width as f64 / disp.width as f64;
            (max_width, ((disp.height as f64 * scale).round() as u32).max(1))
        } else {
            (disp.width.min(64), disp.height.min(64))
        };
        // Keep virtual test PNG compact while reporting exact geometry metadata.
        let png_bytes = generate_synthetic_png(img_w.min(64), img_h.min(64));

        Ok(ScreenshotData {
            device: NodeId::default(),
            native_width: disp.width,
            native_height: disp.height,
            logical_width: disp.logical_width,
            logical_height: disp.logical_height,
            scale_factor: disp.scale_factor,
            image_width: img_w.min(64),
            image_height: img_h.min(64),
            png_bytes,
        })
    }

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        let start = Instant::now();
        let stdout = if let Some(args) = &req.args {
            format!("virtual-exec: {} {}", req.cmd, args.join(" "))
        } else if let Some(rest) = req.cmd.strip_prefix("echo ") {
            format!("{rest}\n")
        } else {
            format!("virtual-shell: {}\n", req.cmd)
        };
        Ok(ExecResult {
            device: NodeId::default(),
            exit_code: 0,
            timed_out: false,
            duration_ms: start.elapsed().as_millis() as u64,
            stdout,
            stderr: String::new(),
            truncated: false,
        })
    }

    async fn inject_input_steps(
        &self,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError> {
        let mut trace_ids = Vec::with_capacity(steps.len());
        let mut cursor = self.cursor.lock().expect("cursor lock");
        let mut recorded = self.injected_steps.lock().expect("steps lock");

        for step in steps {
            let tid = TraceId::new(self.next_trace_id.fetch_add(1, Ordering::Relaxed));
            trace_ids.push(tid);
            recorded.push(step.clone());

            match step.op {
                InputInjectOp::MoveRel => {
                    cursor.0 += step.dx.unwrap_or(0);
                    cursor.1 += step.dy.unwrap_or(0);
                }
                InputInjectOp::MoveAbs => {
                    cursor.0 = step.x.unwrap_or(cursor.0);
                    cursor.1 = step.y.unwrap_or(cursor.1);
                }
                _ => {}
            }
        }
        Ok(trace_ids)
    }

    async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError> {
        self.injected_kvm_ops
            .lock()
            .expect("ops lock")
            .push(op.clone());
        let mut cursor = self.cursor.lock().expect("cursor lock");
        match op {
            KvmOp::MouseMoveRel { dx, dy, .. } => {
                cursor.0 += i32::from(*dx);
                cursor.1 += i32::from(*dy);
            }
            KvmOp::MouseMoveAbs { norm_x, norm_y, .. } => {
                cursor.0 = i32::from(*norm_x);
                cursor.1 = i32::from(*norm_y);
            }
            _ => {}
        }
        Ok(*cursor)
    }
}

// ---------------------------------------------------------------------------
// MockEngine (EngineControl mock for lanx-api & lanx-ui tests)
// ---------------------------------------------------------------------------

struct MockDeviceState {
    summary: DeviceSummary,
    config: LanxConfig,
    generation: u64,
    clipboard: ClipboardPayload,
}

/// Rich stateful `EngineControl` mock pre-populated with Windows (`self`), macOS, and Android peers.
pub struct MockEngine {
    started_at: Instant,
    self_node_id: NodeId,
    devices: RwLock<Vec<MockDeviceState>>,
    kvm_active_target: RwLock<String>,
    transfers: RwLock<Vec<TransferProgress>>,
    telemetry: RwLock<Vec<InputTelemetryRecord>>,
    next_seq: AtomicU64,
    next_trace: AtomicU32,
    events_tx: broadcast::Sender<GatewayEvent>,
}

impl Default for MockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockEngine {
    pub fn new() -> Self {
        Self::with_config(LanxConfig::default())
    }

    /// Initialize all three simulated nodes with the supplied settings.
    pub fn with_config(config: LanxConfig) -> Self {
        let self_id = NodeId::from_bytes([
            0x4a, 0x81, 0xc0, 0x9e, 0x22, 0xf1, 0x00, 0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08,
        ]);
        let mac_id = NodeId::from_bytes([
            0x9b, 0x20, 0xf4, 0x1d, 0x88, 0x3a, 0x77, 0x22, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18,
        ]);
        let and_id = NodeId::from_bytes([
            0xc3, 0x7e, 0x11, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
            0x27, 0x28,
        ]);

        let default_caps =
            CapabilitySet::phase1_defaults(config.security.agent_exec_enabled, config.kvm.enabled)
                .names();

        let mut win_cfg = config.clone();
        win_cfg.node.device_name = "win-workstation".to_string();

        let mut mac_cfg = config.clone();
        mac_cfg.node.device_name = "macbook-pro".to_string();

        let mut and_cfg = config;
        and_cfg.node.device_name = "pixel-9".to_string();

        let devices = vec![
            MockDeviceState {
                summary: DeviceSummary {
                    node_id: self_id,
                    device_name: "win-workstation".to_string(),
                    platform: PlatformKind::Windows,
                    os_version: "Windows 11 24H2".to_string(),
                    app_version: env!("CARGO_PKG_VERSION").to_string(),
                    is_self: true,
                    status: PeerStatus::Connected,
                    addrs: vec!["192.168.1.10:52690".to_string()],
                    rtt_us: Some(0),
                    udp_fastpath_active: true,
                    capabilities: default_caps.clone(),
                    displays: vec![DisplayInfo {
                        index: 0,
                        name: "DISPLAY1".to_string(),
                        width: 2560,
                        height: 1440,
                        logical_width: 2560,
                        logical_height: 1440,
                        scale_factor: 1.0,
                        x: 0,
                        y: 0,
                        is_primary: true,
                    }],
                    permissions: PermissionsStatus::default(),
                },
                config: win_cfg,
                generation: 1,
                clipboard: ClipboardPayload::from_text("hello from windows"),
            },
            MockDeviceState {
                summary: DeviceSummary {
                    node_id: mac_id,
                    device_name: "macbook-pro".to_string(),
                    platform: PlatformKind::Macos,
                    os_version: "macOS 15.2".to_string(),
                    app_version: env!("CARGO_PKG_VERSION").to_string(),
                    is_self: false,
                    status: PeerStatus::Connected,
                    addrs: vec!["192.168.1.24:52690".to_string()],
                    rtt_us: Some(820),
                    udp_fastpath_active: true,
                    capabilities: default_caps.clone(),
                    displays: vec![DisplayInfo {
                        index: 0,
                        name: "Built-in Retina Display".to_string(),
                        width: 2560,
                        height: 1600,
                        logical_width: 1280,
                        logical_height: 800,
                        scale_factor: 2.0,
                        x: 2560,
                        y: 0,
                        is_primary: true,
                    }],
                    permissions: PermissionsStatus {
                        accessibility: Some(true),
                        screen_recording: Some(true),
                        uhid_available: None,
                    },
                },
                config: mac_cfg,
                generation: 1,
                clipboard: ClipboardPayload::from_text("hello from macos"),
            },
            MockDeviceState {
                summary: DeviceSummary {
                    node_id: and_id,
                    device_name: "pixel-9".to_string(),
                    platform: PlatformKind::Android,
                    os_version: "Android 15".to_string(),
                    app_version: env!("CARGO_PKG_VERSION").to_string(),
                    is_self: false,
                    status: PeerStatus::Connected,
                    addrs: vec!["192.168.1.55:52690".to_string()],
                    rtt_us: Some(1450),
                    udp_fastpath_active: true,
                    capabilities: default_caps,
                    displays: vec![DisplayInfo {
                        index: 0,
                        name: "Internal Display".to_string(),
                        width: 1080,
                        height: 2400,
                        logical_width: 412,
                        logical_height: 915,
                        scale_factor: 2.625,
                        x: -1080,
                        y: 0,
                        is_primary: true,
                    }],
                    permissions: PermissionsStatus {
                        accessibility: None,
                        screen_recording: Some(true),
                        uhid_available: Some(true),
                    },
                },
                config: and_cfg,
                generation: 1,
                clipboard: ClipboardPayload::from_text("hello from android"),
            },
        ];

        let (events_tx, _) = broadcast::channel(256);
        Self {
            started_at: Instant::now(),
            self_node_id: self_id,
            devices: RwLock::new(devices),
            kvm_active_target: RwLock::new("self".to_string()),
            transfers: RwLock::new(Vec::new()),
            telemetry: RwLock::new(Vec::new()),
            next_seq: AtomicU64::new(1),
            next_trace: AtomicU32::new(1000),
            events_tx,
        }
    }

    fn resolve_index(devices: &[MockDeviceState], selector: &str) -> Result<usize, LanxError> {
        let sel = selector.trim();
        if sel.is_empty() || sel.eq_ignore_ascii_case("self") || sel.eq_ignore_ascii_case("local")
        {
            return devices
                .iter()
                .position(|d| d.summary.is_self)
                .ok_or_else(|| LanxError::device_not_found(sel));
        }
        if let Ok(parsed_id) = sel.parse::<NodeId>() {
            if let Some(pos) = devices.iter().position(|d| d.summary.node_id == parsed_id) {
                return Ok(pos);
            }
        }
        if let Some(pos) = devices
            .iter()
            .position(|d| d.summary.device_name.eq_ignore_ascii_case(sel))
        {
            return Ok(pos);
        }
        let platform_matches: Vec<usize> = devices
            .iter()
            .enumerate()
            .filter(|(_, d)| d.summary.platform.as_str().eq_ignore_ascii_case(sel))
            .map(|(i, _)| i)
            .collect();
        match platform_matches.len() {
            1 => Ok(platform_matches[0]),
            n if n > 1 => {
                let details = platform_matches
                    .into_iter()
                    .map(|i| {
                        serde_json::json!({
                            "node_id": devices[i].summary.node_id,
                            "device_name": devices[i].summary.device_name,
                        })
                    })
                    .collect::<Vec<_>>();
                Err(LanxError::ambiguous_device(sel, serde_json::Value::Array(details)))
            }
            _ => Err(LanxError::device_not_found(sel)),
        }
    }
}

#[async_trait]
impl EngineControl for MockEngine {
    async fn manage_audio_overview(&self) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let cfg = &devices[Self::resolve_index(&devices, "self")?].config;
        let peers: Vec<_> = devices
            .iter()
            .map(|d| &d.summary)
            .filter(|d| !d.is_self)
            .map(|d| {
                let p = cfg.effective_peer_policy(&d.node_id.to_string(), &d.device_name);
                let supported = d.platform == PlatformKind::Macos;
                let active = supported && cfg.audio.enabled && p.audio_enabled;
                rpc::ManagedAudioPeerStatus {
                    node_id: d.node_id,
                    device_name: d.device_name.clone(),
                    platform: d.platform.clone(),
                    online: d.status == PeerStatus::Connected,
                    udp_fastpath_active: d.udp_fastpath_active,
                    rtt_us: d.rtt_us,
                    capture_supported: supported,
                    audio_enabled: p.audio_enabled,
                    audio_volume: p.audio_volume,
                    audio_muted: p.audio_muted,
                    audio_mute_remote_speaker: p.audio_mute_remote_speaker,
                    audio_mute_remote_on_disconnect: p.audio_mute_remote_on_disconnect,
                    stream_state: if !supported {
                        AudioPeerStreamState::Unsupported
                    } else if active {
                        AudioPeerStreamState::Streaming
                    } else {
                        AudioPeerStreamState::Inactive
                    },
                    active_gain_percent: if active && !p.audio_muted && !cfg.audio.master_muted {
                        p.audio_volume * cfg.audio.master_volume / 100
                    } else {
                        0
                    },
                    peak_level: 0.0,
                    buffer_ms: 0,
                    packets_rx: 0,
                    packets_lost: 0,
                    loss_percent: 0.0,
                    last_error: None,
                }
            })
            .collect();
        let active_streams = peers
            .iter()
            .filter(|p| p.stream_state == AudioPeerStreamState::Streaming)
            .count();
        Ok(rpc::ManageAudioOverviewResponse {
            config: cfg.audio.clone(),
            playback_supported: true,
            playback_active: active_streams > 0,
            output_device_name: None,
            playback_error: None,
            active_streams,
            kvm_active_target: self.kvm_active_target.read().expect("kvm lock").clone(),
            peers,
        })
    }

    async fn update_audio_config(
        &self,
        req: rpc::UpdateAudioConfigRequest,
    ) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        {
            let mut devices = self.devices.write().expect("devices lock");
            let idx = Self::resolve_index(&devices, "self")?;
            let mut cfg = devices[idx].config.clone();
            req.apply(&mut cfg.audio);
            cfg.validate()?;
            devices[idx].config = cfg;
            devices[idx].generation += 1;
        }
        self.manage_audio_overview().await
    }

    async fn update_audio_peer(
        &self,
        req: rpc::UpdateAudioPeerRequest,
    ) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        {
            let mut devices = self.devices.write().expect("devices lock");
            let idx = Self::resolve_index(&devices, "self")?;
            let peer = &devices[Self::resolve_index(&devices, &req.device)?].summary;
            if peer.is_self {
                return Err(LanxError::invalid_request("expected a remote device"));
            }
            let mut cfg = devices[idx].config.clone();
            let key = peer.node_id.to_string();
            let mut policy = cfg.effective_peer_policy(&key, &peer.device_name);
            req.apply(&mut policy);
            cfg.peers.insert(key, policy);
            cfg.validate()?;
            devices[idx].config = cfg;
            devices[idx].generation += 1;
        }
        self.manage_audio_overview().await
    }

    async fn health(&self) -> HealthResponse {
        HealthResponse {
            status: "ok".to_string(),
            node_id: self.self_node_id,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }

    async fn list_devices(
        &self,
        _req: ListDevicesRequest,
    ) -> Result<ListDevicesResponse, LanxError> {
        let devices = self
            .devices
            .read()
            .expect("devices lock")
            .iter()
            .map(|d| d.summary.clone())
            .collect();
        Ok(ListDevicesResponse {
            self_node_id: self.self_node_id,
            kvm_active_target: self.kvm_active_target.read().expect("kvm lock").clone(),
            devices,
        })
    }

    async fn get_config(&self, req: GetConfigRequest) -> Result<GetConfigResponse, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.device)?;
        let dev = &devices[idx];
        let mut cfg_val = dev.config.to_json_value(req.redact_secrets);
        if let Some(section) = &req.section {
            cfg_val = cfg_val
                .get(section)
                .cloned()
                .ok_or_else(|| LanxError::invalid_request(format!("unknown config section '{section}'")))?;
        }
        Ok(GetConfigResponse {
            device: dev.summary.node_id,
            generation: dev.generation,
            config: cfg_val,
        })
    }

    async fn patch_config(&self, req: PatchConfigRequest) -> Result<PatchConfigResponse, LanxError> {
        let mut devices = self.devices.write().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.device)?;
        let dev = &mut devices[idx];
        let outcome = dev.config.merge_patch(&req.patch)?;

        if !req.dry_run {
            dev.config = outcome.candidate.clone();
            dev.generation += 1;
            let _ = self.events_tx.send(GatewayEvent::ConfigUpdated {
                device: dev.summary.node_id,
                generation: dev.generation,
                changed_paths: outcome.changed_paths.clone(),
            });
        }

        Ok(PatchConfigResponse {
            device: dev.summary.node_id,
            applied: !req.dry_run,
            generation: dev.generation,
            changed_paths: outcome.changed_paths,
            rekey_triggered: outcome.rekey_triggered,
            effective_config: outcome.candidate.to_json_value(true),
        })
    }

    async fn tail_input_events(
        &self,
        req: TailInputEventsRequest,
    ) -> Result<TailInputEventsResponse, LanxError> {
        let target_filter = if let Some(t) = &req.target_device {
            let devices = self.devices.read().expect("devices lock");
            let idx = Self::resolve_index(&devices, t)?;
            Some(devices[idx].summary.node_id)
        } else {
            None
        };

        let records = self.telemetry.read().expect("telemetry lock");
        let since = req.since_seq.unwrap_or(0);
        let limit = req.max_events.clamp(1, 1000);

        let filtered: Vec<InputTelemetryRecord> = records
            .iter()
            .filter(|r| r.seq > since)
            .filter(|r| target_filter.map_or(true, |tid| r.target_device == tid))
            .filter(|r| req.kinds.is_empty() || req.kinds.contains(&r.kind))
            .take(limit)
            .cloned()
            .collect();

        let next_seq = filtered
            .last()
            .map(|r| r.seq)
            .or_else(|| records.last().map(|r| r.seq))
            .unwrap_or(since);

        let mut gains = Vec::new();
        let mut one_ways = Vec::new();
        let mut matched_hotkey_rules: BTreeMap<String, usize> = BTreeMap::new();
        let mut ack_missing = 0usize;

        for r in &filtered {
            if let Some(g) = r.transform.applied_gain {
                gains.push(g);
            }
            if let Some(rule) = &r.transform.matched_hotkey_rule {
                *matched_hotkey_rules.entry(rule.clone()).or_insert(0) += 1;
            }
            if r.remote_inject.ack_received {
                if let Some(ow) = r.remote_inject.one_way_est_us {
                    one_ways.push(ow);
                }
            } else {
                ack_missing += 1;
            }
        }
        one_ways.sort_unstable();

        let mean_applied_gain = if gains.is_empty() {
            None
        } else {
            Some(gains.iter().sum::<f64>() / gains.len() as f64)
        };
        let max_applied_gain = gains.into_iter().reduce(f64::max);
        let p50_one_way_us = if one_ways.is_empty() {
            None
        } else {
            Some(one_ways[one_ways.len() / 2])
        };
        let p95_one_way_us = if one_ways.is_empty() {
            None
        } else {
            let idx = ((one_ways.len() - 1) * 95) / 100;
            Some(one_ways[idx])
        };
        let ack_loss_rate = if filtered.is_empty() {
            0.0
        } else {
            ack_missing as f64 / filtered.len() as f64
        };

        Ok(TailInputEventsResponse {
            next_seq,
            summary: TelemetrySummary {
                event_count: filtered.len(),
                mean_applied_gain,
                max_applied_gain,
                p50_one_way_us,
                p95_one_way_us,
                ack_loss_rate,
                matched_hotkey_rules,
            },
            events: filtered,
        })
    }

    async fn send_file(&self, req: SendFileRequest) -> Result<SendFileResponse, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let src_idx = Self::resolve_index(&devices, &req.source_device)?;
        let dst_idx = Self::resolve_index(&devices, &req.target_device)?;
        let src_id = devices[src_idx].summary.node_id;
        let dst_id = devices[dst_idx].summary.node_id;
        drop(devices);

        let tid = TransferId::new_random();
        let file_name = std::path::Path::new(&req.source_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin");
        let saved_path = format!("/Downloads/Lanx/{file_name}");
        let digest = blake3::hash(req.source_path.as_bytes()).to_hex().to_string();

        let progress = TransferProgress {
            transfer_id: tid,
            direction: TransferDirection::Send,
            source_device: src_id,
            target_device: dst_id,
            status: TransferStatus::Completed,
            files_count: 1,
            bytes_transferred: 4096,
            total_bytes: 4096,
            elapsed_ms: 5,
            throughput_mbps: 100.0,
            saved_paths: vec![saved_path.clone()],
            blake3: vec![digest.clone()],
            error: None,
        };
        self.transfers.write().expect("tx lock").push(progress.clone());
        let _ = self.events_tx.send(GatewayEvent::TransferProgress(progress));

        Ok(SendFileResponse {
            transfer_id: tid,
            status: TransferStatus::Completed,
            files_count: 1,
            total_bytes: 4096,
            elapsed_ms: 5,
            throughput_mbps: 100.0,
            saved_paths: vec![saved_path],
            blake3: vec![digest],
        })
    }

    async fn upload_file_bytes(
        &self,
        target_device: String,
        file_name: String,
        _dest_subpath: Option<String>,
        bytes: Vec<u8>,
    ) -> Result<SendFileResponse, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let dst_idx = Self::resolve_index(&devices, &target_device)?;
        let dst_id = devices[dst_idx].summary.node_id;
        drop(devices);

        let tid = TransferId::new_random();
        let total = bytes.len() as u64;
        let digest = blake3::hash(&bytes).to_hex().to_string();
        let saved_path = format!("/Downloads/Lanx/{file_name}");

        let progress = TransferProgress {
            transfer_id: tid,
            direction: TransferDirection::Send,
            source_device: self.self_node_id,
            target_device: dst_id,
            status: TransferStatus::Completed,
            files_count: 1,
            bytes_transferred: total,
            total_bytes: total,
            elapsed_ms: 2,
            throughput_mbps: 120.0,
            saved_paths: vec![saved_path.clone()],
            blake3: vec![digest.clone()],
            error: None,
        };
        self.transfers.write().expect("tx lock").push(progress.clone());
        let _ = self.events_tx.send(GatewayEvent::TransferProgress(progress));

        Ok(SendFileResponse {
            transfer_id: tid,
            status: TransferStatus::Completed,
            files_count: 1,
            total_bytes: total,
            elapsed_ms: 2,
            throughput_mbps: 120.0,
            saved_paths: vec![saved_path],
            blake3: vec![digest],
        })
    }

    async fn list_transfers(&self) -> Result<Vec<TransferProgress>, LanxError> {
        Ok(self.transfers.read().expect("tx lock").clone())
    }

    async fn clipboard(&self, req: ClipboardRequest) -> Result<ClipboardResponse, LanxError> {
        let mut devices = self.devices.write().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.device)?;
        let dev = &mut devices[idx];

        match req.action {
            ClipboardAction::Get => {
                let (format, content) = match dev.clipboard.format {
                    ClipboardFormat::Text => (
                        ClipboardApiFormat::Text,
                        String::from_utf8_lossy(&dev.clipboard.data).to_string(),
                    ),
                    ClipboardFormat::ImagePng => (
                        ClipboardApiFormat::ImagePngBase64,
                        base64::engine::general_purpose::STANDARD.encode(&dev.clipboard.data),
                    ),
                };
                Ok(ClipboardResponse {
                    device: dev.summary.node_id,
                    format,
                    content,
                    byte_len: dev.clipboard.data.len(),
                    blake3: dev.clipboard.blake3_hex(),
                })
            }
            ClipboardAction::Set => {
                let content_str = req
                    .content
                    .ok_or_else(|| LanxError::invalid_request("clipboard set requires 'content'"))?;
                let payload = match req.format {
                    ClipboardApiFormat::Text => ClipboardPayload::from_text(content_str.clone()),
                    ClipboardApiFormat::ImagePngBase64 => {
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(&content_str)
                            .map_err(|e| LanxError::invalid_request(format!("invalid base64: {e}")))?;
                        ClipboardPayload::from_png(decoded)
                    }
                };
                let byte_len = payload.data.len();
                let blake3 = payload.blake3_hex();
                dev.clipboard = payload;
                let _ = self.events_tx.send(GatewayEvent::ClipboardUpdated {
                    device: dev.summary.node_id,
                    format: req.format,
                    byte_len,
                    blake3: blake3.clone(),
                });
                Ok(ClipboardResponse {
                    device: dev.summary.node_id,
                    format: req.format,
                    content: content_str,
                    byte_len,
                    blake3,
                })
            }
        }
    }

    async fn screenshot(&self, req: ScreenshotRequest) -> Result<ScreenshotData, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.device)?;
        let dev = &devices[idx];
        let disp = dev
            .summary
            .displays
            .iter()
            .find(|d| d.index == req.display_index)
            .or_else(|| dev.summary.displays.first())
            .cloned()
            .unwrap_or(DisplayInfo {
                index: 0,
                name: "Virtual".to_string(),
                width: 1920,
                height: 1080,
                logical_width: 1920,
                logical_height: 1080,
                scale_factor: 1.0,
                x: 0,
                y: 0,
                is_primary: true,
            });
        let png_bytes = generate_synthetic_png(16, 16);
        Ok(ScreenshotData {
            device: dev.summary.node_id,
            native_width: disp.width,
            native_height: disp.height,
            logical_width: disp.logical_width,
            logical_height: disp.logical_height,
            scale_factor: disp.scale_factor,
            image_width: 16,
            image_height: 16,
            png_bytes,
        })
    }

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.device)?;
        let dev = &devices[idx];
        if !dev.config.security.agent_exec_enabled {
            return Err(LanxError::rpc(
                crate::wire::error_code::EXEC_DISABLED,
                "exec_cmd is disabled by security.agent_exec_enabled = false",
            ));
        }
        Ok(ExecResult {
            device: dev.summary.node_id,
            exit_code: 0,
            timed_out: false,
            duration_ms: 4,
            stdout: format!("mock-exec({}) -> {}\n", dev.summary.device_name, req.cmd),
            stderr: String::new(),
            truncated: false,
        })
    }

    async fn inject_input(&self, req: InputInjectRequest) -> Result<InputInjectResponse, LanxError> {
        let start = Instant::now();
        let devices = self.devices.read().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.device)?;
        let target_id = devices[idx].summary.node_id;
        let target_platform = devices[idx].summary.platform.clone();
        drop(devices);

        let mut trace_ids = Vec::with_capacity(req.steps.len());
        for step in &req.steps {
            let tid = TraceId::new(self.next_trace.fetch_add(1, Ordering::Relaxed));
            trace_ids.push(tid);

            if req.route_via_kvm {
                let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
                let rec = match step.op {
                    InputInjectOp::MoveRel => {
                        let dx = step.dx.unwrap_or(0);
                        let dy = step.dy.unwrap_or(0);
                        InputTelemetryRecord {
                            seq,
                            trace_id: tid,
                            timestamp_ms: now_epoch_ms(),
                            source_device: self.self_node_id,
                            target_device: target_id,
                            synthetic: true,
                            kind: TelemetryEventKind::MouseMove,
                            capture: CaptureTelemetry {
                                dx_raw: Some(dx),
                                dy_raw: Some(dy),
                                dt_us: Some(1000),
                                speed_counts_per_ms: Some(((dx * dx + dy * dy) as f64).sqrt()),
                                ..Default::default()
                            },
                            transform: TransformTelemetry {
                                curve_mode: Some("power".to_string()),
                                applied_gain: Some(1.25),
                                dx_out: Some(((dx as f64) * 1.25).round() as i32),
                                dy_out: Some(((dy as f64) * 1.25).round() as i32),
                                ..Default::default()
                            },
                            remote_inject: RemoteInjectTelemetry {
                                ack_received: true,
                                rtt_est_us: Some(900),
                                one_way_est_us: Some(450),
                                cursor_after: Some([500 + dx, 500 + dy]),
                                clamped_edge: None,
                                ok: true,
                            },
                        }
                    }
                    InputInjectOp::KeyChord | InputInjectOp::KeyTap => {
                        let chord_str = step.chord.as_deref().unwrap_or("A");
                        let parsed = hid::parse_chord(chord_str).ok();
                        let matched_rule = if target_platform == PlatformKind::Macos
                            && chord_str.eq_ignore_ascii_case("Ctrl+C")
                        {
                            Some("win_ctrl_c_to_mac_cmd_c".to_string())
                        } else {
                            None
                        };
                        InputTelemetryRecord {
                            seq,
                            trace_id: tid,
                            timestamp_ms: now_epoch_ms(),
                            source_device: self.self_node_id,
                            target_device: target_id,
                            synthetic: true,
                            kind: TelemetryEventKind::Key,
                            capture: CaptureTelemetry {
                                hid_page: parsed.as_ref().map(|c| c.hid_page),
                                hid_usage: parsed.as_ref().map(|c| c.hid_usage),
                                key_name: Some(chord_str.to_string()),
                                mods_raw: parsed.as_ref().map(|c| c.modifiers.bits()).unwrap_or(0),
                                ..Default::default()
                            },
                            transform: TransformTelemetry {
                                hid_usage_out: parsed.as_ref().map(|c| c.hid_usage),
                                mods_out: Some(if matched_rule.is_some() {
                                    hid::ModifierMask::LMETA.bits()
                                } else {
                                    parsed.as_ref().map(|c| c.modifiers.bits()).unwrap_or(0)
                                }),
                                key_name_out: Some(if matched_rule.is_some() {
                                    "Meta+C".to_string()
                                } else {
                                    chord_str.to_string()
                                }),
                                matched_hotkey_rule: matched_rule,
                                ..Default::default()
                            },
                            remote_inject: RemoteInjectTelemetry {
                                ack_received: true,
                                rtt_est_us: Some(800),
                                one_way_est_us: Some(400),
                                cursor_after: None,
                                clamped_edge: None,
                                ok: true,
                            },
                        }
                    }
                    _ => InputTelemetryRecord {
                        seq,
                        trace_id: tid,
                        timestamp_ms: now_epoch_ms(),
                        source_device: self.self_node_id,
                        target_device: target_id,
                        synthetic: true,
                        kind: TelemetryEventKind::MouseButton,
                        capture: CaptureTelemetry::default(),
                        transform: TransformTelemetry::default(),
                        remote_inject: RemoteInjectTelemetry {
                            ack_received: true,
                            rtt_est_us: Some(800),
                            one_way_est_us: Some(400),
                            cursor_after: None,
                            clamped_edge: None,
                            ok: true,
                        },
                    },
                };
                self.telemetry.write().expect("telemetry lock").push(rec.clone());
                let _ = self.events_tx.send(GatewayEvent::TelemetryInput(rec));
            }
        }

        Ok(InputInjectResponse {
            device: target_id,
            steps_executed: req.steps.len(),
            trace_ids,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    async fn set_kvm_focus(&self, req: KvmFocusRequest) -> Result<KvmFocusResponse, LanxError> {
        let devices = self.devices.read().expect("devices lock");
        let idx = Self::resolve_index(&devices, &req.target_device)?;
        let active = if devices[idx].summary.is_self {
            "self".to_string()
        } else {
            devices[idx].summary.node_id.to_string()
        };
        drop(devices);

        *self.kvm_active_target.write().expect("kvm lock") = active.clone();
        let _ = self.events_tx.send(GatewayEvent::KvmFocusChanged {
            active_target: active.clone(),
        });
        Ok(KvmFocusResponse {
            active_target: active,
        })
    }

    fn subscribe_gateway_events(&self) -> broadcast::Receiver<GatewayEvent> {
        self.events_tx.subscribe()
    }
}
