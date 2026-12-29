//! Top-level `LanxEngine` implementing `EngineControl`: universal `device` selector resolution,
//! bidirectional peer Control RPC router, live config hot-reload propagation, zero-approval
//! file transfer orchestration, clipboard sync, and KVM synthetic input / telemetry routing.

#[path = "audio/mod.rs"]
pub mod audio;
mod management;
mod power;
mod vfs;

use self::vfs::VfsState;
use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use lanx_kvm::{KvmEngine, PeerTargetInfo};
use lanx_proto::caps::{cap, CapabilitySet};
use lanx_proto::kvm_capture::{AtomicKvmGate, CapturedInputEvent};
use lanx_proto::rpc::{
    self, ClipboardAction, ClipboardApiFormat, ClipboardFormat, ClipboardPayload, ClipboardRequest,
    ClipboardResponse, DeviceInfoSnapshot, DeviceSummary, DisplayInfo, ExecRequest, ExecResult,
    FileAcceptResponse, FileOfferRequest, GatewayEvent, GetConfigRequest, GetConfigResponse,
    HealthResponse, InputInjectRequest, InputInjectResponse, KvmFocusRequest, KvmFocusResponse,
    ListDevicesRequest, ListDevicesResponse, PatchConfigRequest, PatchConfigResponse, PeerStatus,
    PingPayload, PongPayload, ScreenshotData, ScreenshotRequest, SendFileRequest, SendFileResponse,
    TailInputEventsRequest, TailInputEventsResponse, TransferProgress, TransferStatus,
};
use lanx_proto::wire::{error_code, msg_type, Envelope, RpcError};
use lanx_proto::{
    EngineControl, IncomingEnvelope, KvmBackend, LanxConfig, LanxError, MeshEvent, MeshTransport,
    NodeId, PeerConnectionInfo, PlatformAdapter, PlatformKind, TransferId,
};

use crate::clipboard_sync::ClipboardSync;
use crate::config_store::ConfigStore;
use crate::kvm_bridge::KvmBridge;
use crate::known_peers::KnownPeers;
use crate::transfer::{sanitize_rel_path, FileTransferManager};
use crate::MountController;

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

type DisplayGeometry = (u32, i32, i32, u32, u32, u32, u32, u32, bool);

fn display_geometry_fingerprint(displays: &[DisplayInfo]) -> Vec<DisplayGeometry> {
    displays
        .iter()
        .map(|d| {
            (
                d.index,
                d.x,
                d.y,
                d.width,
                d.height,
                d.logical_width,
                d.logical_height,
                (d.scale_factor * 1000.0).round() as u32,
                d.is_primary,
            )
        })
        .collect()
}

#[cfg(test)]
mod display_geometry_tests {
    use super::*;

    #[test]
    fn fingerprint_changes_for_scaling_and_layout() {
        let display = DisplayInfo {
            index: 0,
            name: "TestDisplay-1".into(),
            x: 0,
            y: 0,
            width: 2560,
            height: 1440,
            logical_width: 2560,
            logical_height: 1440,
            scale_factor: 1.0,
            is_primary: true,
        };
        let original = display_geometry_fingerprint(std::slice::from_ref(&display));
        assert_eq!(original, display_geometry_fingerprint(&[display.clone()]));
        assert_ne!(original, display_geometry_fingerprint(&[]));
        for updated in [
            DisplayInfo {
                logical_width: 1600,
                ..display.clone()
            },
            DisplayInfo {
                logical_height: 900,
                ..display.clone()
            },
            DisplayInfo {
                scale_factor: 2.0,
                ..display.clone()
            },
            DisplayInfo {
                x: -1440,
                ..display.clone()
            },
            DisplayInfo {
                y: -69,
                ..display.clone()
            },
            DisplayInfo {
                index: 1,
                ..display.clone()
            },
            DisplayInfo {
                is_primary: false,
                ..display.clone()
            },
        ] {
            assert_ne!(original, display_geometry_fingerprint(&[updated]));
        }
    }
}

/// Optional wire body for `clip.get` Control RPC requests.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ClipGetRpcRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_format: Option<ClipboardFormat>,
}

/// Resolved target of a universal `device` selector (`PROTOCOL.md §8.1`).
#[derive(Clone, Debug)]
pub enum ResolvedDevice {
    Local(NodeId),
    Remote(PeerConnectionInfo),
}

impl ResolvedDevice {
    pub fn node_id(&self) -> NodeId {
        match self {
            Self::Local(id) => *id,
            Self::Remote(peer) => peer.node_id,
        }
    }
}

struct EngineInner {
    audio: audio::AudioService,
    started_at: Instant,
    vfs: VfsState,
    config_store: Arc<ConfigStore>,
    mesh: Arc<dyn MeshTransport>,
    platform: Arc<dyn PlatformAdapter>,
    kvm: Arc<dyn KvmBackend>,
    kvm_bridge: Arc<KvmBridge>,
    transfer_mgr: Arc<FileTransferManager>,
    clipboard_sync: Arc<ClipboardSync>,
    events_tx: broadcast::Sender<GatewayEvent>,
    pending_rpcs: Mutex<HashMap<(NodeId, u64), oneshot::Sender<Envelope>>>,
    next_msg_id: AtomicU64,
    peer_info_cache: Arc<RwLock<HashMap<NodeId, DeviceInfoSnapshot>>>,
    known_peers: KnownPeers,
    mount_controller: RwLock<Option<Arc<dyn MountController>>>,
    applied_generation: tokio::sync::Mutex<u64>,
    topology_apply: tokio::sync::Mutex<()>,
    android_wake: tokio::sync::Mutex<()>,
    // Serialize OS assertions with cleanup so a completed cleanup cannot erase a newer pulse.
    remote_keep_awake_peers: Arc<tokio::sync::Mutex<HashSet<NodeId>>>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Top-level `lanx` engine wiring `MeshTransport`, `PlatformAdapter`, `KvmBackend`,
/// `KvmBridge`, `ConfigStore`, `FileTransferManager`, and `ClipboardSync`.
pub struct LanxEngine {
    inner: Arc<EngineInner>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for LanxEngine {
    fn drop(&mut self) {
        self.inner.stop_audio();
        let _ = self.shutdown_tx.send(true);
        self.inner.kvm_bridge.stop();
        self.inner.config_store.stop_watcher();
    }
}

impl LanxEngine {
    /// Starts `LanxEngine` with a fresh `KvmEngine` initialized from `config`.
    pub async fn start(
        config_path: PathBuf,
        config: LanxConfig,
        mesh: Arc<dyn MeshTransport>,
        platform: Arc<dyn PlatformAdapter>,
    ) -> Result<Arc<Self>, LanxError> {
        let kvm_engine = Arc::new(KvmEngine::new(config.clone()));
        let kvm: Arc<dyn KvmBackend> = Arc::clone(&kvm_engine) as Arc<dyn KvmBackend>;
        Self::start_internal(config_path, config, mesh, platform, kvm, kvm_engine, true).await
    }

    /// Starts `LanxEngine` with a caller-supplied `KvmBackend` (loading `config_path` if present).
    pub async fn start_with_kvm(
        config_path: PathBuf,
        mesh: Arc<dyn MeshTransport>,
        platform: Arc<dyn PlatformAdapter>,
        kvm: Arc<dyn KvmBackend>,
    ) -> Result<Arc<Self>, LanxError> {
        let config = if config_path.exists() {
            let text = std::fs::read_to_string(&config_path).map_err(LanxError::Io)?;
            LanxConfig::from_toml_str(&text)?
        } else {
            LanxConfig::initialized()
        };
        let kvm_engine = Arc::new(KvmEngine::with_gate(config.clone(), kvm.gate()));
        Self::start_internal(config_path, config, mesh, platform, kvm, kvm_engine, false).await
    }

    async fn start_internal(
        config_path: PathBuf,
        config: LanxConfig,
        mesh: Arc<dyn MeshTransport>,
        platform: Arc<dyn PlatformAdapter>,
        kvm: Arc<dyn KvmBackend>,
        kvm_engine: Arc<KvmEngine>,
        same_kvm_instance: bool,
    ) -> Result<Arc<Self>, LanxError> {
        let config_store = ConfigStore::new(config_path, config)?;
        let (config, _) = config_store.snapshot();
        kvm.apply_config(&config);
        if !same_kvm_instance {
            kvm_engine.apply_config(&config);
        }
        let vfs = VfsState::open(config_store.config_path(), mesh.local_node_id()).await;
        let known_peers = KnownPeers::open(config_store.config_path());
        let (events_tx, _) = broadcast::channel(512);
        let transfer_mgr =
            FileTransferManager::new(Arc::clone(&config_store), Arc::clone(&mesh), events_tx.clone());
        let clipboard_sync = Arc::new(ClipboardSync::new());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let peer_info_cache = Arc::new(RwLock::new(HashMap::new()));

        let kvm_bridge = KvmBridge::start(
            Arc::clone(&config_store),
            Arc::clone(&mesh),
            Arc::clone(&platform),
            Arc::clone(&kvm),
            kvm_engine,
            same_kvm_instance,
            events_tx.clone(),
            Arc::clone(&peer_info_cache),
            shutdown_rx.clone(),
        )
        .await;

        let mut caps = mesh.local_capabilities();
        let audio_cap =
            lanx_proto::Capability::audio_stream(platform.audio_capture_supported(), cfg!(windows));
        if caps.get(cap::AUDIO_STREAM) != Some(&audio_cap) {
            caps.insert(audio_cap);
            mesh.update_local_capabilities(caps).await?;
        }
        kvm_bridge
            .audio_mixer
            .set_kvm_focus_target(&kvm.active_target());
        let (control_tx, mut control_rx) = mpsc::channel(32);
        let inner = Arc::new(EngineInner {
            audio: audio::AudioService::new(kvm_bridge.audio_mixer.clone(), control_tx),
            started_at: Instant::now(),
            vfs,
            config_store: Arc::clone(&config_store),
            mesh: Arc::clone(&mesh),
            platform: Arc::clone(&platform),
            kvm: Arc::clone(&kvm),
            kvm_bridge,
            transfer_mgr,
            clipboard_sync: Arc::clone(&clipboard_sync),
            events_tx: events_tx.clone(),
            pending_rpcs: Mutex::new(HashMap::new()),
            next_msg_id: AtomicU64::new(1),
            peer_info_cache,
            known_peers,
            mount_controller: RwLock::new(None),
            applied_generation: tokio::sync::Mutex::new(0),
            topology_apply: tokio::sync::Mutex::new(()),
            android_wake: tokio::sync::Mutex::new(()),
            remote_keep_awake_peers: Arc::new(tokio::sync::Mutex::new(HashSet::new())),
            shutdown_rx: shutdown_rx.clone(),
        });

        // 1. Start config.toml filesystem watcher with live reload propagation.
        {
            let inner_reload = Arc::clone(&inner);
            config_store.start_watcher(
                shutdown_rx.clone(),
                Arc::new(move |new_cfg, generation, changed_paths| {
                    let inner_task = Arc::clone(&inner_reload);
                    tokio::spawn(async move {
                        inner_task
                            .propagate_config_reload(&new_cfg, generation, changed_paths)
                            .await;
                    });
                }),
            );
        }

        // 2. Start clipboard auto-sync background loop.
        clipboard_sync.spawn_auto_sync_loop(
            Arc::clone(&config_store),
            Arc::clone(&mesh),
            Arc::clone(&platform),
            events_tx.clone(),
            shutdown_rx.clone(),
        );

        // 3. Bridge KVM telemetry events to GatewayEvent::TelemetryInput.
        {
            let mut tel_rx = kvm.subscribe_telemetry();
            let ev_tx = events_tx.clone();
            let mut stop_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        res = tel_rx.recv() => {
                            match res {
                                Ok(rec) => {
                                    let _ = ev_tx.send(GatewayEvent::TelemetryInput(rec));
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
        }

        // 4. Start inbound MeshEvent / Control RPC dispatcher.
        {
            let inner_mesh = Arc::clone(&inner);
            let mut mesh_rx = mesh.subscribe_events();
            let mut stop_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        res = mesh_rx.recv() => {
                            match res {
                                Ok(event) => {
                                    inner_mesh.handle_mesh_event(event).await;
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
        }

        // Preserve wire order across Start / Renew / Stop. A macOS permission
        // prompt must not stall the mesh dispatcher or the lease watchdog.
        let audio_engine = Arc::clone(&inner);
        let mut audio_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = audio_shutdown.changed() => break,
                    Some(incoming) = control_rx.recv() => {
                        Arc::clone(&audio_engine).dispatch_inbound_envelope(incoming).await;
                    }
                }
            }
        });
        tokio::spawn(Arc::clone(&inner).watch_audio());

        // 4b. Seed peer_info_cache + topology for any peers that already connected before
        // `mesh_rx` subscribed above (prevents startup race leaving default 1920x1080 rects).
        {
            let inner_seed = Arc::clone(&inner);
            tokio::spawn(async move {
                let peers = inner_seed.mesh.connected_peers().await;
                let mut updated = false;
                for peer in peers {
                    inner_seed.vfs_peer_connected(&peer);
                    inner_seed
                        .known_peers
                        .remember(inner_seed.peer_to_summary(&peer));
                    if !peer.negotiated_caps.supports(cap::DEVICE_INFO) {
                        continue;
                    }
                    if let Ok(info) = inner_seed
                        .call_peer_rpc::<(), DeviceInfoSnapshot>(
                            &peer,
                            Some(cap::DEVICE_INFO),
                            msg_type::DEVICE_GET_INFO,
                            &(),
                            Duration::from_secs(3),
                        )
                        .await
                    {
                        if inner_seed.cache_initial_peer_info(peer.node_id, info) {
                            inner_seed
                                .known_peers
                                .remember(inner_seed.peer_to_summary(&peer));
                            updated = true;
                        }
                    }
                }
                if updated {
                    inner_seed.kvm_bridge.refresh_topology_peers_only().await;
                }
            });
        }

        // 5. Poll display geometry off the KVM hot path.
        tokio::spawn(Arc::clone(&inner).watch_display_geometry(shutdown_rx.clone()));
        tokio::spawn(Arc::clone(&inner).watch_power_keep_awake(shutdown_rx));

        Ok(Arc::new(Self { inner, shutdown_tx }))
    }

    /// Wait for remote Stop acknowledgements before tearing down the mesh.
    pub async fn shutdown_audio(&self) {
        self.inner.drain_audio().await;
    }

    /// Gracefully stops background watchers, KVM capture/watchdog, and loops.
    pub fn shutdown(&self) {
        self.inner.stop_audio();
        let _ = self.shutdown_tx.send(true);
        self.inner.kvm_bridge.stop();
        self.inner.config_store.stop_watcher();
    }

    pub fn config_path(&self) -> PathBuf {
        self.inner.config_store.config_path().to_path_buf()
    }

    pub fn config_store(&self) -> &Arc<ConfigStore> {
        &self.inner.config_store
    }

    pub fn mesh(&self) -> &Arc<dyn MeshTransport> {
        &self.inner.mesh
    }

    pub fn platform(&self) -> &Arc<dyn PlatformAdapter> {
        &self.inner.platform
    }

    pub fn kvm(&self) -> &Arc<dyn KvmBackend> {
        &self.inner.kvm
    }

    pub fn kvm_bridge(&self) -> &Arc<KvmBridge> {
        &self.inner.kvm_bridge
    }

    pub fn kvm_gate(&self) -> Arc<AtomicKvmGate> {
        self.inner.kvm_bridge.gate()
    }

    pub fn kvm_capture_sender(&self) -> mpsc::UnboundedSender<CapturedInputEvent> {
        self.inner.kvm_bridge.capture_sender()
    }

    /// Sends a raw Control RPC request to a remote peer and returns the raw response `Envelope`
    /// (useful for tests exercising forward compatibility & `sys.unsupported`).
    pub async fn send_raw_rpc(
        &self,
        peer_id: NodeId,
        msg_type_name: &str,
        payload_bytes: Vec<u8>,
        timeout: Duration,
    ) -> Result<Envelope, LanxError> {
        self.inner
            .send_raw_rpc(peer_id, msg_type_name, payload_bytes, timeout)
            .await
    }
}

impl EngineInner {
    fn next_id(&self) -> u64 {
        self.next_msg_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn propagate_config_reload(
        self: &Arc<Self>,
        cfg: &LanxConfig,
        generation: u64,
        changed_paths: Vec<String>,
    ) -> Option<(Vec<rpc::ManagedMountStatus>, Vec<String>)> {
        let mut applied = self.applied_generation.lock().await;
        if generation <= *applied || *self.shutdown_rx.borrow() {
            return None;
        }
        self.apply_audio_config(cfg).await;
        self.reconcile_remote_keep_awake().await;
        self.kvm.apply_config(cfg);
        self.kvm_bridge.on_config_reloaded(cfg).await;
        if let Err(e) = self.mesh.apply_network_config(cfg).await {
            tracing::warn!(error = %e, "mesh.apply_network_config failed during reload");
        }
        let mut new_caps =
            CapabilitySet::phase1_defaults(cfg.security.agent_exec_enabled, cfg.kvm.enabled);
        new_caps.insert(lanx_proto::Capability::audio_stream(
            self.platform.audio_capture_supported(),
            cfg!(windows),
        ));
        if let Err(e) = self.mesh.update_local_capabilities(new_caps).await {
            tracing::warn!(error = %e, "mesh.update_local_capabilities failed during reload");
        }
        let mounts = self.mount_snapshot(cfg, true).await;
        *applied = generation;
        if changed_paths.iter().any(|path| path == "node.device_name") {
            self.announce_local_device_info().await;
        }
        let _ = self.events_tx.send(GatewayEvent::ConfigUpdated {
            device: self.mesh.local_node_id(),
            generation,
            changed_paths,
        });
        Some(mounts)
    }

    /// Resolves a universal `device` selector per `PROTOCOL.md §8.1`:
    /// `"self"`/`"local"`/empty -> exact `NodeId` -> case-insensitive `device_name` -> unique platform alias.
    async fn resolve_device(&self, selector: &str) -> Result<ResolvedDevice, LanxError> {
        let sel = selector.trim();
        let self_id = self.mesh.local_node_id();
        if sel.is_empty() || sel.eq_ignore_ascii_case("self") || sel.eq_ignore_ascii_case("local") {
            return Ok(ResolvedDevice::Local(self_id));
        }

        let peers = self.mesh.connected_peers().await;

        // 1. Exact NodeId match
        if let Ok(parsed_id) = sel.parse::<NodeId>() {
            if parsed_id == self_id {
                return Ok(ResolvedDevice::Local(self_id));
            }
            if let Some(p) = peers.iter().find(|p| p.node_id == parsed_id) {
                return Ok(ResolvedDevice::Remote(p.clone()));
            }
        }

        // 2. Case-insensitive exact device_name match (across self + connected peers)
        let (cfg, _) = self.config_store.snapshot();
        let mut name_matches: Vec<(NodeId, String, Option<PeerConnectionInfo>)> = Vec::new();
        if cfg.node.device_name.eq_ignore_ascii_case(sel) {
            name_matches.push((self_id, cfg.node.device_name.clone(), None));
        }
        for p in &peers {
            let name = self.peer_device_name(p);
            if name.eq_ignore_ascii_case(sel) || p.device_name.eq_ignore_ascii_case(sel) {
                name_matches.push((p.node_id, name, Some(p.clone())));
            }
        }
        if name_matches.len() == 1 {
            return match name_matches.remove(0).2 {
                Some(p) => Ok(ResolvedDevice::Remote(p)),
                None => Ok(ResolvedDevice::Local(self_id)),
            };
        } else if name_matches.len() > 1 {
            let details = name_matches
                .into_iter()
                .map(|(nid, name, _)| {
                    serde_json::json!({ "node_id": nid, "device_name": name })
                })
                .collect::<Vec<_>>();
            return Err(LanxError::ambiguous_device(
                sel,
                serde_json::Value::Array(details),
            ));
        }

        // 3. Unique platform alias match ("windows", "macos", "android", "linux")
        let target_plat = PlatformKind::parse_lossy(sel);
        let self_plat = self.platform.platform_kind();
        let mut plat_matches: Vec<(NodeId, String, Option<PeerConnectionInfo>)> = Vec::new();
        if self_plat == target_plat || self_plat.as_str().eq_ignore_ascii_case(sel) {
            plat_matches.push((self_id, cfg.node.device_name.clone(), None));
        }
        for p in &peers {
            if p.platform == target_plat || p.platform.as_str().eq_ignore_ascii_case(sel) {
                plat_matches.push((p.node_id, p.device_name.clone(), Some(p.clone())));
            }
        }

        match plat_matches.len() {
            1 => match plat_matches.remove(0).2 {
                Some(p) => Ok(ResolvedDevice::Remote(p)),
                None => Ok(ResolvedDevice::Local(self_id)),
            },
            n if n > 1 => {
                let details = plat_matches
                    .into_iter()
                    .map(|(nid, name, _)| {
                        serde_json::json!({ "node_id": nid, "device_name": name })
                    })
                    .collect::<Vec<_>>();
                Err(LanxError::ambiguous_device(
                    sel,
                    serde_json::Value::Array(details),
                ))
            }
            _ => Err(LanxError::device_not_found(sel)),
        }
    }

    async fn send_raw_rpc(
        &self,
        peer_id: NodeId,
        msg_type_name: &str,
        payload_bytes: Vec<u8>,
        timeout: Duration,
    ) -> Result<Envelope, LanxError> {
        let msg_id = self.next_id();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_rpcs
                .lock()
                .expect("pending_rpcs lock")
                .insert((peer_id, msg_id), tx);
        }

        let env = Envelope {
            msg_type: msg_type_name.to_string(),
            msg_id,
            reply_to: None,
            flags: lanx_proto::wire::FLAG_REQUEST,
            payload: payload_bytes,
        };

        if let Err(e) = self.mesh.send_control(peer_id, env).await {
            self.pending_rpcs
                .lock()
                .expect("pending_rpcs lock")
                .remove(&(peer_id, msg_id));
            return Err(e);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(LanxError::Disconnected(format!(
                "peer {peer_id} disconnected while awaiting reply to '{msg_type_name}'"
            ))),
            Err(_) => {
                self.pending_rpcs
                    .lock()
                    .expect("pending_rpcs lock")
                    .remove(&(peer_id, msg_id));
                Err(LanxError::Timeout(format!(
                    "RPC '{msg_type_name}' to peer {peer_id} timed out after {}ms",
                    timeout.as_millis()
                )))
            }
        }
    }

    async fn call_peer_rpc<Req, Resp>(
        &self,
        peer: &PeerConnectionInfo,
        required_cap: Option<&str>,
        msg_type_name: &str,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp, LanxError>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        if let Some(cap_name) = required_cap {
            if !peer.negotiated_caps.supports(cap_name) {
                return Err(LanxError::capability_unsupported(cap_name));
            }
        }

        let payload = rmp_serde::to_vec_named(req)
            .map_err(|e| LanxError::Wire(lanx_proto::WireError::MsgPackEncode(e)))?;
        let reply = self
            .send_raw_rpc(peer.node_id, msg_type_name, payload, timeout)
            .await?;

        if reply.is_error() {
            let rpc_err: RpcError = reply.decode_payload().unwrap_or_else(|_| {
                RpcError::new(
                    error_code::INTERNAL_ERROR,
                    format!("remote peer returned error for '{msg_type_name}'"),
                )
            });
            return Err(LanxError::Rpc(rpc_err));
        }

        Ok(reply.decode_payload()?)
    }

    async fn handle_mesh_event(self: &Arc<Self>, event: MeshEvent) {
        match event {
            MeshEvent::AudioFrame(incoming) => {
                if self.audio.mixer.push_frame(incoming.from, &incoming.frame) {
                    // Refresh badges on stream start without publishing every PCM packet.
                    if let Some(peer) = self.mesh.peer_info(incoming.from).await {
                        let _ = self
                            .events_tx
                            .send(GatewayEvent::PeerUpdated(self.peer_to_summary(&peer)));
                    }
                }
            }
            MeshEvent::PeerConnected(peer) => {
                self.audio.changed.notify_one();
                self.vfs_peer_connected(&peer);
                tracing::info!(
                    node_id = %peer.node_id,
                    device_name = %peer.device_name,
                    platform = %peer.platform,
                    addrs = ?peer.addrs,
                    "peer connected"
                );
                let summary = self.peer_to_summary(&peer);
                self.known_peers.remember(summary.clone());
                let _ = self.events_tx.send(GatewayEvent::PeerUpdated(summary));

                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    if let Ok(info) = inner
                        .call_peer_rpc::<(), DeviceInfoSnapshot>(
                            &peer,
                            Some(cap::DEVICE_INFO),
                            msg_type::DEVICE_GET_INFO,
                            &(),
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        if !inner.cache_initial_peer_info(peer.node_id, info) {
                            return;
                        }
                        inner.kvm_bridge.refresh_topology_peers_only().await;
                        let updated_summary = inner.peer_to_summary(&peer);
                        inner.known_peers.remember(updated_summary.clone());
                        let _ = inner
                            .events_tx
                            .send(GatewayEvent::PeerUpdated(updated_summary));
                    }
                });
            }
            MeshEvent::PeerUpdated(peer) => {
                self.audio.changed.notify_one();
                let summary = self.peer_to_summary(&peer);
                self.known_peers.remember(summary.clone());
                let _ = self.events_tx.send(GatewayEvent::PeerUpdated(summary));
            }
            MeshEvent::PeerDisconnected(peer_id) => {
                self.audio.disconnect(peer_id);
                if let Some(known) = self.known_peers.snapshot().remove(&peer_id.to_string()) {
                    let mut device = known.device;
                    device.status = PeerStatus::Disconnected;
                    device.udp_fastpath_active = false;
                    device.rtt_us = None;
                    let _ = self.events_tx.send(GatewayEvent::PeerUpdated(device));
                }
                tracing::info!(node_id = %peer_id, "peer disconnected");
                self.peer_info_cache
                    .write()
                    .expect("peer info cache lock")
                    .remove(&peer_id);

                // Drop any pending RPC waiters for this disconnected peer.
                {
                    let mut pending = self.pending_rpcs.lock().expect("pending_rpcs lock");
                    pending.retain(|(pid, _), _| *pid != peer_id);
                }
                self.remove_remote_keep_awake_peer(peer_id).await;
                // KVM focus reclaim, gate release, and held-key cleanup are handled by `KvmBridge`.
            }
            MeshEvent::ControlEnvelope(incoming) => {
                if let Some(orig_id) = incoming.envelope.reply_to {
                    let waiter = self
                        .pending_rpcs
                        .lock()
                        .expect("pending_rpcs lock")
                        .remove(&(incoming.from, orig_id));
                    if let Some(tx) = waiter {
                        let _ = tx.send(incoming.envelope);
                        return;
                    }
                }

                if incoming.envelope.msg_type == msg_type::AUDIO_CONTROL {
                    if incoming.envelope.reply_to.is_none() {
                        let _ = self.audio.control_tx.try_send(incoming);
                    }
                    return;
                }

                // Keep activity notifications ordered with peer disconnects.
                if incoming.envelope.msg_type == msg_type::POWER_KEEP_AWAKE {
                    Arc::clone(self).dispatch_inbound_envelope(incoming).await;
                    return;
                }

                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    inner.dispatch_inbound_envelope(incoming).await;
                });
            }
            MeshEvent::KvmFrame(_) => {
                // Handled exclusively by `KvmBridge` (injection, EnterScreen warp,
                // ResetAllInputs/LeaveScreen cleanup, and TelemetryAck correlation).
            }
        }
    }

    async fn dispatch_inbound_envelope(self: Arc<Self>, incoming: IncomingEnvelope) {
        let from = incoming.from;
        let env = incoming.envelope;
        let is_req = env.is_request();
        let req_id = env.msg_id;

        match env.msg_type.as_str() {
            msg_type::VFS_STAT
            | msg_type::VFS_LIST
            | msg_type::VFS_READ
            | msg_type::VFS_WRITE
            | msg_type::VFS_TRUNCATE
            | msg_type::VFS_MKDIR
            | msg_type::VFS_RENAME
            | msg_type::VFS_DELETE
            | msg_type::VFS_SEARCH
            | msg_type::VFS_RECENT
            | msg_type::VFS_DISK_USAGE => self.dispatch_vfs(from, env).await,
            msg_type::SYS_PING => {
                if is_req {
                    let res = env.decode_payload::<PingPayload>().map(|p| PongPayload {
                        echo_mono_us: p.sent_mono_us,
                    });
                    self.send_rpc_reply(from, msg_type::SYS_PONG, req_id, res.map_err(LanxError::Wire))
                        .await;
                }
            }
            msg_type::AUDIO_CONTROL if !env.is_error() && env.reply_to.is_none() => {
                let result = match env.decode_payload::<rpc::AudioControlRequest>() {
                    Ok(req) if is_req || req.action == rpc::AudioControlAction::Stop => {
                        self.audio_control(from, req).await
                    }
                    Ok(_) => return,
                    Err(err) => Err(err.into()),
                };
                if is_req {
                    self.send_rpc_reply(from, msg_type::AUDIO_CONTROL, req_id, result)
                        .await;
                }
            }
            msg_type::POWER_KEEP_AWAKE => {
                if !is_req
                    && !env.is_error()
                    && env.reply_to.is_none()
                    && env.decode_payload::<rpc::PowerKeepAwakePayload>().is_ok()
                {
                    self.honor_remote_keep_awake(from).await;
                }
            }
            msg_type::DEVICE_GET_INFO => {
                if is_req {
                    let res = self.local_device_info().await;
                    self.send_rpc_reply(from, msg_type::DEVICE_INFO, req_id, res)
                        .await;
                }
            }
            msg_type::DEVICE_INFO => {
                if let Ok(info) = env.decode_payload::<DeviceInfoSnapshot>() {
                    {
                        let mut cache = self.peer_info_cache.write().expect("peer info cache lock");
                        self.vfs.remember_info(from, &info);
                        cache.insert(from, info);
                    }
                    self.kvm_bridge.refresh_topology_peers_only().await;
                    if let Some(peer) = self.mesh.peer_info(from).await {
                        let summary = self.peer_to_summary(&peer);
                        self.known_peers.remember(summary.clone());
                        let _ = self.events_tx.send(GatewayEvent::PeerUpdated(summary));
                    }
                }
            }
            msg_type::AGENT_GET_CONFIG => {
                if is_req {
                    let res = match env.decode_payload::<GetConfigRequest>() {
                        Ok(req) => self.get_config_local(req),
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::AGENT_GET_CONFIG, req_id, res)
                        .await;
                }
            }
            msg_type::AGENT_PATCH_CONFIG => {
                if is_req {
                    let res = match env.decode_payload::<PatchConfigRequest>() {
                        // A peer must never be able to grant itself command execution.
                        Ok(req) if req.patch["security"]["agent_exec_enabled"] == true => {
                            Err(LanxError::permission_denied(
                                "enable security.agent_exec_enabled locally in the target's config.toml",
                            ))
                        }
                        Ok(req) => self.patch_config_local(req).await,
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::AGENT_PATCH_CONFIG, req_id, res)
                        .await;
                }
            }
            msg_type::FILE_OFFER => {
                if is_req {
                    let res = match env.decode_payload::<FileOfferRequest>() {
                        Ok(offer) => self.transfer_mgr.handle_file_offer(from, offer).await,
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::FILE_ACCEPT, req_id, res)
                        .await;
                }
            }
            msg_type::FILE_COMPLETE | msg_type::FILE_CANCEL => {
                tracing::debug!(from = %from, msg_type = %env.msg_type, "received file transfer notice");
            }
            msg_type::FILE_RELAY_SEND => {
                if is_req {
                    let res = match env.decode_payload::<SendFileRequest>() {
                        Ok(mut req) => {
                            req.source_device = "self".to_string();
                            self.send_file_impl(req).await
                        }
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::FILE_RELAY_SEND, req_id, res)
                        .await;
                }
            }
            msg_type::CLIP_GET => {
                if is_req {
                    let pref = env
                        .decode_payload::<ClipGetRpcRequest>()
                        .ok()
                        .and_then(|r| r.preferred_format);
                    let res = self.platform.clipboard_get(pref).await;
                    self.send_rpc_reply(from, msg_type::CLIP_GET, req_id, res)
                        .await;
                }
            }
            msg_type::CLIP_SET => {
                if is_req {
                    let res = match env.decode_payload::<ClipboardPayload>() {
                        Ok(payload) => {
                            let (cfg, _) = self.config_store.snapshot();
                            // Record hash for echo suppression and set locally without re-broadcasting back.
                            if payload.data.len() > cfg.clipboard.max_bytes {
                                Err(LanxError::invalid_request(format!(
                                    "clipboard payload ({} bytes) exceeds clipboard.max_bytes ({})",
                                    payload.data.len(),
                                    cfg.clipboard.max_bytes
                                )))
                            } else {
                                self.clipboard_sync
                                    .record_hash(ClipboardSync::digest_of(&payload));
                                match self.platform.clipboard_set(payload.clone()).await {
                                    Ok(()) => {
                                        let api_fmt = match payload.format {
                                            ClipboardFormat::Text => ClipboardApiFormat::Text,
                                            ClipboardFormat::ImagePng => {
                                                ClipboardApiFormat::ImagePngBase64
                                            }
                                        };
                                        let _ = self.events_tx.send(GatewayEvent::ClipboardUpdated {
                                            device: self.mesh.local_node_id(),
                                            format: api_fmt,
                                            byte_len: payload.data.len(),
                                            blake3: payload.blake3_hex(),
                                        });
                                        Ok(payload)
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                        }
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::CLIP_SET, req_id, res)
                        .await;
                }
            }
            msg_type::CLIP_PUSH => {
                if let Ok(payload) = env.decode_payload::<ClipboardPayload>() {
                    let Some(peer) = self.mesh.peer_info(from).await else {
                        return;
                    };
                    let (cfg, _) = self.config_store.snapshot();
                    let policy =
                        cfg.effective_peer_policy(&from.to_string(), &self.peer_device_name(&peer));
                    if !policy.enabled || !policy.clipboard_enabled {
                        return;
                    }
                    let api_fmt = match payload.format {
                        ClipboardFormat::Text => ClipboardApiFormat::Text,
                        ClipboardFormat::ImagePng => ClipboardApiFormat::ImagePngBase64,
                    };
                    let byte_len = payload.data.len();
                    let blake3 = payload.blake3_hex();
                    if let Ok(true) = self
                        .clipboard_sync
                        .apply_remote_push(
                            self.platform.as_ref(),
                            payload,
                            cfg.clipboard.auto_sync,
                            cfg.clipboard.sync_images,
                            cfg.clipboard.max_bytes,
                        )
                        .await
                    {
                        let _ = self.events_tx.send(GatewayEvent::ClipboardUpdated {
                            device: self.mesh.local_node_id(),
                            format: api_fmt,
                            byte_len,
                            blake3,
                        });
                    }
                }
            }
            msg_type::AGENT_SCREENSHOT => {
                if is_req {
                    let res = match env.decode_payload::<ScreenshotRequest>() {
                        Ok(req) => self.screenshot_local(req.display_index, req.max_width).await,
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::AGENT_SCREENSHOT, req_id, res)
                        .await;
                }
            }
            msg_type::AGENT_EXEC => {
                if is_req {
                    let res = match env.decode_payload::<ExecRequest>() {
                        Ok(req) => self.exec_cmd_local(req).await,
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::AGENT_EXEC, req_id, res)
                        .await;
                }
            }
            msg_type::AGENT_INJECT => {
                if is_req {
                    let res = match env.decode_payload::<InputInjectRequest>() {
                        Ok(req) => self.inject_input_impl(req).await,
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::AGENT_INJECT, req_id, res)
                        .await;
                }
            }
            msg_type::AGENT_TAIL_TELEMETRY => {
                if is_req {
                    let res = match env.decode_payload::<TailInputEventsRequest>() {
                        Ok(req) => self.tail_input_events_local(req).await,
                        Err(e) => Err(LanxError::Wire(e)),
                    };
                    self.send_rpc_reply(from, msg_type::AGENT_TAIL_TELEMETRY, req_id, res)
                        .await;
                }
            }
            unknown => {
                if is_req {
                    let err = RpcError::new(
                        error_code::UNSUPPORTED_MSG,
                        format!("unsupported Control message type '{unknown}'"),
                    );
                    if let Ok(reply) = Envelope::error(
                        msg_type::SYS_UNSUPPORTED,
                        self.next_id(),
                        Some(req_id),
                        &err,
                    ) {
                        let _ = self.mesh.send_control(from, reply).await;
                    }
                } else {
                    tracing::debug!(from = %from, msg_type = %unknown, "ignoring unknown notification");
                }
            }
        }
    }

    async fn send_rpc_reply<T: Serialize>(
        &self,
        to: NodeId,
        reply_type: &str,
        reply_to: u64,
        result: Result<T, LanxError>,
    ) {
        let msg_id = self.next_id();
        let envelope = match result {
            Ok(val) => match Envelope::response(reply_type, msg_id, reply_to, &val) {
                Ok(e) => e,
                Err(e) => {
                    let rpc_err = RpcError::new(error_code::INTERNAL_ERROR, e.to_string());
                    Envelope::error(reply_type, msg_id, Some(reply_to), &rpc_err)
                        .expect("RpcError always encodes")
                }
            },
            Err(err) => Envelope::error(reply_type, msg_id, Some(reply_to), &err.to_rpc_error())
                .expect("RpcError always encodes"),
        };
        let _ = self.mesh.send_control(to, envelope).await;
    }

    async fn watch_display_geometry(self: Arc<Self>, mut stop_rx: watch::Receiver<bool>) {
        let platform = self.platform.platform_kind();
        let period = if platform == PlatformKind::Android {
            2
        } else {
            1
        };
        let mut interval = tokio::time::interval(Duration::from_secs(period));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_geometry = None;

        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = interval.tick() => {}
            }

            let Ok(displays) = self.platform.displays().await else {
                continue;
            };
            let geometry = display_geometry_fingerprint(&displays);
            if last_geometry.as_ref() == Some(&geometry) {
                continue;
            }

            self.kvm_bridge
                .update_local_displays(displays.clone())
                .await;
            if last_geometry.replace(geometry).is_some() {
                let Ok(mut info) = self.local_device_info().await else {
                    continue;
                };
                // Publish the geometry already applied to the local KVM topology.
                info.displays = displays;
                tracing::info!(%platform, displays = ?info.displays, "local display geometry changed");
                if let Ok(env) = Envelope::notify(msg_type::DEVICE_INFO, 0, &info) {
                    for peer in self.mesh.connected_peers().await {
                        if peer.negotiated_caps.supports(cap::DEVICE_INFO) {
                            let _ = self.mesh.send_control(peer.node_id, env.clone()).await;
                        }
                    }
                }
                let _ = self
                    .events_tx
                    .send(GatewayEvent::PeerUpdated(self.local_summary(info)));
            }
        }
    }

    async fn local_device_info(&self) -> Result<DeviceInfoSnapshot, LanxError> {
        let (cfg, _) = self.config_store.snapshot();
        let mut info = self
            .platform
            .device_info(
                self.mesh.local_node_id(),
                &cfg.node.device_name,
                env!("CARGO_PKG_VERSION"),
            )
            .await?;
        if info.local_ips.is_empty() {
            info.local_ips = self.mesh.local_addrs();
        }
        Ok(info)
    }

    fn local_summary(&self, info: DeviceInfoSnapshot) -> DeviceSummary {
        DeviceSummary {
            node_id: self.mesh.local_node_id(),
            device_name: info.device_name,
            platform: info.platform,
            os_version: info.os_version,
            app_version: info.app_version,
            is_self: true,
            status: PeerStatus::Connected,
            addrs: self.mesh.local_addrs(),
            rtt_us: Some(0),
            udp_fastpath_active: true,
            capabilities: self.mesh.local_capabilities().names(),
            displays: info.displays,
            permissions: info.permissions,
        }
    }

    fn cache_initial_peer_info(&self, id: NodeId, info: DeviceInfoSnapshot) -> bool {
        // A device.info notification may arrive while the initial RPC is still in flight.
        let mut cache = self.peer_info_cache.write().expect("peer info cache lock");
        if let Entry::Vacant(entry) = cache.entry(id) {
            self.vfs.remember_info(id, &info);
            entry.insert(info);
            true
        } else {
            false
        }
    }

    fn peer_device_name(&self, peer: &PeerConnectionInfo) -> String {
        self.peer_info_cache
            .read()
            .expect("peer info cache lock")
            .get(&peer.node_id)
            .map(|info| info.device_name.clone())
            .unwrap_or_else(|| peer.device_name.clone())
    }

    fn peer_to_summary(&self, peer: &PeerConnectionInfo) -> DeviceSummary {
        let cached = self
            .peer_info_cache
            .read()
            .expect("peer info cache lock")
            .get(&peer.node_id)
            .cloned();
        DeviceSummary {
            node_id: peer.node_id,
            device_name: cached
                .as_ref()
                .map(|info| info.device_name.clone())
                .unwrap_or_else(|| peer.device_name.clone()),
            platform: peer.platform.clone(),
            os_version: cached
                .as_ref()
                .map(|c| c.os_version.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| peer.os_version.clone()),
            app_version: peer.app_version.clone(),
            is_self: false,
            status: peer.status,
            addrs: peer.addrs.clone(),
            rtt_us: peer.rtt_us,
            udp_fastpath_active: peer.udp_fastpath_active,
            capabilities: peer.negotiated_caps.names(),
            displays: cached.as_ref().map(|c| c.displays.clone()).unwrap_or_default(),
            permissions: cached
                .as_ref()
                .map(|c| c.permissions.clone())
                .unwrap_or_default(),
        }
    }

    fn get_config_local(&self, req: GetConfigRequest) -> Result<GetConfigResponse, LanxError> {
        let (cfg, generation) = self.config_store.snapshot();
        let mut cfg_val = cfg.to_json_value(req.redact_secrets);
        if let Some(section) = &req.section {
            cfg_val = cfg_val.get(section).cloned().ok_or_else(|| {
                LanxError::invalid_request(format!("unknown config section '{section}'"))
            })?;
        }
        Ok(GetConfigResponse {
            device: self.mesh.local_node_id(),
            generation,
            config: cfg_val,
        })
    }

    async fn patch_config_local(
        self: &Arc<Self>,
        req: PatchConfigRequest,
    ) -> Result<PatchConfigResponse, LanxError> {
        let (outcome, generation) = self.config_store.patch(&req.patch, req.dry_run).await?;
        if !req.dry_run {
            self.propagate_config_reload(
                &outcome.candidate,
                generation,
                outcome.changed_paths.clone(),
            )
            .await;
        }
        Ok(PatchConfigResponse {
            device: self.mesh.local_node_id(),
            applied: !req.dry_run,
            generation,
            changed_paths: outcome.changed_paths,
            rekey_triggered: outcome.rekey_triggered,
            effective_config: outcome.candidate.to_json_value(true),
        })
    }

    async fn screenshot_local(
        &self,
        display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError> {
        let mut shot = self.platform.screenshot(display_index, max_width).await?;
        shot.device = self.mesh.local_node_id();
        Ok(shot)
    }

    async fn exec_cmd_local(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        let (cfg, _) = self.config_store.snapshot();
        if !cfg.security.agent_exec_enabled {
            return Err(LanxError::rpc(
                error_code::EXEC_DISABLED,
                "exec_cmd is disabled by security.agent_exec_enabled = false",
            ));
        }
        let mut res = self.platform.exec_cmd(req).await?;
        res.device = self.mesh.local_node_id();
        Ok(res)
    }

    async fn tail_input_events_local(
        &self,
        mut req: TailInputEventsRequest,
    ) -> Result<TailInputEventsResponse, LanxError> {
        if let Some(target_sel) = req.target_device.as_deref() {
            let resolved = self.resolve_device(target_sel).await?;
            req.target_device = Some(resolved.node_id().to_string());
        }
        self.kvm.tail_telemetry(req).await
    }

    async fn inject_input_impl(
        &self,
        req: InputInjectRequest,
    ) -> Result<InputInjectResponse, LanxError> {
        let start = Instant::now();
        let resolved = self.resolve_device(&req.device).await?;

        if req.route_via_kvm {
            let (cfg, _) = self.config_store.snapshot();
            let (target_id, target_name, target_platform) = match resolved {
                ResolvedDevice::Local(id) => (
                    id,
                    cfg.node.device_name.clone(),
                    self.platform.platform_kind(),
                ),
                ResolvedDevice::Remote(peer) => {
                    (peer.node_id, peer.device_name, peer.platform)
                }
            };
            let trace_ids = self
                .kvm
                .inject_synthetic(
                    self.mesh.local_node_id(),
                    target_id,
                    &target_name,
                    target_platform,
                    &req.steps,
                )
                .await?;
            return Ok(InputInjectResponse {
                device: target_id,
                steps_executed: req.steps.len(),
                trace_ids,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }

        match resolved {
            ResolvedDevice::Local(id) => {
                let trace_ids = self.platform.inject_input_steps(&req.steps).await?;
                Ok(InputInjectResponse {
                    device: id,
                    steps_executed: req.steps.len(),
                    trace_ids,
                    elapsed_us: start.elapsed().as_micros() as u64,
                })
            }
            ResolvedDevice::Remote(peer) => {
                let mut remote_req = req;
                remote_req.device = "self".to_string();
                self.call_peer_rpc(
                    &peer,
                    Some(cap::AGENT_INJECT),
                    msg_type::AGENT_INJECT,
                    &remote_req,
                    DEFAULT_RPC_TIMEOUT,
                )
                .await
            }
        }
    }

    async fn send_file_impl(&self, req: SendFileRequest) -> Result<SendFileResponse, LanxError> {
        let source = self.resolve_device(&req.source_device).await?;
        let target = self.resolve_device(&req.target_device).await?;

        match (source, target) {
            // Peer-A -> Peer-B relayed send triggered from this node!
            (ResolvedDevice::Remote(src_peer), dst) => {
                let mut forwarded = req;
                forwarded.source_device = "self".to_string();
                forwarded.target_device = dst.node_id().to_string();
                self.call_peer_rpc(
                    &src_peer,
                    Some(cap::FILE_STREAM),
                    msg_type::FILE_RELAY_SEND,
                    &forwarded,
                    Duration::from_secs(300),
                )
                .await
            }
            // Local -> Local copy
            (ResolvedDevice::Local(_), ResolvedDevice::Local(_)) => {
                let src_path = PathBuf::from(&req.source_path);
                let items = tokio::task::spawn_blocking(move || {
                    FileTransferManager::collect_source_files(&src_path)
                })
                .await
                .map_err(|e| LanxError::Other(format!("file scan worker failed: {e}")))??;
                self.transfer_mgr
                    .copy_local_files(items, req.dest_subpath)
                    .await
            }
            // Local -> Remote peer Bulk streaming transfer
            (ResolvedDevice::Local(_), ResolvedDevice::Remote(target_peer)) => {
                let src_path = PathBuf::from(&req.source_path);
                let items = tokio::task::spawn_blocking(move || {
                    FileTransferManager::collect_source_files(&src_path)
                })
                .await
                .map_err(|e| LanxError::Other(format!("file scan worker failed: {e}")))??;
                let (cfg, _) = self.config_store.snapshot();
                let chunk_size = cfg.transfer.chunk_size_bytes;
                let transfer_id = TransferId::new_random();
                let manifest = items.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>();
                let total_bytes: u64 = manifest.iter().map(|e| e.size).sum();
                let files_count = manifest.len();

                let offer = FileOfferRequest {
                    transfer_id,
                    files: manifest,
                    chunk_size,
                    dest_subpath: req.dest_subpath,
                };
                let accept: FileAcceptResponse = self
                    .call_peer_rpc(
                        &target_peer,
                        Some(cap::FILE_STREAM),
                        msg_type::FILE_OFFER,
                        &offer,
                        DEFAULT_RPC_TIMEOUT,
                    )
                    .await?;

                let ticket: [u8; 32] = accept.bulk_ticket.try_into().map_err(|_| {
                    LanxError::rpc(
                        error_code::TRANSFER_FAILED,
                        "remote file.accept returned invalid bulk_ticket length",
                    )
                })?;

                if req.wait_for_completion {
                    self.transfer_mgr
                        .stream_files_to_peer(
                            target_peer.node_id,
                            transfer_id,
                            ticket,
                            items,
                            chunk_size,
                        )
                        .await
                } else {
                    let mgr = Arc::clone(&self.transfer_mgr);
                    let tid = target_peer.node_id;
                    tokio::spawn(async move {
                        let _ = mgr
                            .stream_files_to_peer(tid, transfer_id, ticket, items, chunk_size)
                            .await;
                    });
                    Ok(SendFileResponse {
                        transfer_id,
                        status: TransferStatus::InProgress,
                        files_count,
                        total_bytes,
                        elapsed_ms: 0,
                        throughput_mbps: 0.0,
                        saved_paths: accept.dest_paths,
                        blake3: Vec::new(),
                    })
                }
            }
        }
    }
}

#[async_trait]
impl EngineControl for LanxEngine {
    async fn manage_audio_overview(&self) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        Ok(self.inner.audio_overview().await)
    }

    async fn update_audio_config(
        &self,
        req: rpc::UpdateAudioConfigRequest,
    ) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        self.patch_audio(|cfg| {
            let mut audio = cfg.audio.clone();
            req.apply(&mut audio);
            Ok(serde_json::json!({"audio": audio}))
        })
        .await
    }

    async fn update_audio_peer(
        &self,
        req: rpc::UpdateAudioPeerRequest,
    ) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        self.patch_audio_peer(req).await
    }

    async fn manage_overview(&self) -> Result<rpc::ManageOverviewResponse, LanxError> {
        self.overview().await
    }

    async fn manage_apply_topology(
        &self,
        req: rpc::ApplyTopologyRequest,
    ) -> Result<rpc::ApplyTopologyResponse, LanxError> {
        self.apply_topology(req).await
    }

    async fn manage_update_peer_policy(
        &self,
        req: rpc::UpdatePeerPolicyRequest,
    ) -> Result<rpc::UpdatePeerPolicyResponse, LanxError> {
        self.update_peer_policy(req).await
    }

    async fn manage_apply_mounts(
        &self,
        req: rpc::ApplyMountsRequest,
    ) -> Result<rpc::ApplyMountsResponse, LanxError> {
        self.apply_mounts(req).await
    }

    async fn manage_open_mount(&self, req: rpc::OpenMountRequest) -> Result<(), LanxError> {
        self.open_mount(req).await
    }

    async fn manage_get_autostart(&self) -> Result<rpc::AutostartStatus, LanxError> {
        self.get_autostart().await
    }

    async fn manage_set_autostart(
        &self,
        req: rpc::SetAutostartRequest,
    ) -> Result<rpc::AutostartStatus, LanxError> {
        self.set_autostart(req).await
    }

    async fn manage_android_status(&self) -> Result<rpc::AndroidAdbStatusResponse, LanxError> {
        self.android_status().await
    }

    async fn manage_android_pair(
        &self,
        req: rpc::AndroidAdbPairRequest,
    ) -> Result<rpc::AndroidAdbPairResponse, LanxError> {
        self.android_pair(req).await
    }

    async fn manage_android_wake(
        &self,
        req: rpc::AndroidAdbWakeRequest,
    ) -> Result<rpc::AndroidAdbWakeResponse, LanxError> {
        self.android_wake(req).await
    }

    async fn vfs_stat(&self, req: rpc::VfsStatRequest) -> Result<rpc::VfsStatResponse, LanxError> {
        self.inner.vfs_stat(req).await
    }

    async fn vfs_list(&self, req: rpc::VfsListRequest) -> Result<rpc::VfsListResponse, LanxError> {
        self.inner.vfs_list(req).await
    }

    async fn vfs_read(&self, req: rpc::VfsReadRequest) -> Result<rpc::VfsReadResponse, LanxError> {
        self.inner.vfs_read(req).await
    }

    async fn vfs_write(
        &self,
        req: rpc::VfsWriteRequest,
    ) -> Result<rpc::VfsWriteResponse, LanxError> {
        self.inner.vfs_write(req).await
    }

    async fn vfs_truncate(
        &self,
        req: rpc::VfsTruncateRequest,
    ) -> Result<rpc::VfsTruncateResponse, LanxError> {
        self.inner.vfs_truncate(req).await
    }

    async fn vfs_mkdir(
        &self,
        req: rpc::VfsMkdirRequest,
    ) -> Result<rpc::VfsMkdirResponse, LanxError> {
        self.inner.vfs_mkdir(req).await
    }

    async fn vfs_rename(
        &self,
        req: rpc::VfsRenameRequest,
    ) -> Result<rpc::VfsRenameResponse, LanxError> {
        self.inner.vfs_rename(req).await
    }

    async fn vfs_delete(
        &self,
        req: rpc::VfsDeleteRequest,
    ) -> Result<rpc::VfsDeleteResponse, LanxError> {
        self.inner.vfs_delete(req).await
    }

    async fn vfs_search(
        &self,
        req: rpc::VfsSearchRequest,
    ) -> Result<rpc::VfsSearchResponse, LanxError> {
        self.inner.vfs_search(req).await
    }

    async fn vfs_recent(
        &self,
        req: rpc::VfsRecentRequest,
    ) -> Result<rpc::VfsRecentResponse, LanxError> {
        self.inner.vfs_recent(req).await
    }

    async fn vfs_disk_usage(
        &self,
        req: rpc::VfsDiskUsageRequest,
    ) -> Result<rpc::VfsDiskUsageResponse, LanxError> {
        self.inner.vfs_disk_usage(req).await
    }

    async fn vfs_transfer(
        &self,
        req: rpc::VfsTransferRequest,
    ) -> Result<rpc::VfsTransferResponse, LanxError> {
        self.inner.vfs_transfer(req).await
    }

    async fn health(&self) -> HealthResponse {
        HealthResponse {
            status: "ok".to_string(),
            node_id: self.inner.mesh.local_node_id(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_ms: self.inner.started_at.elapsed().as_millis() as u64,
        }
    }

    async fn list_devices(
        &self,
        _req: ListDevicesRequest,
    ) -> Result<ListDevicesResponse, LanxError> {
        let local_info = self.inner.local_device_info().await?;
        let mut devices = vec![self.inner.local_summary(local_info)];

        let peers = self.inner.mesh.connected_peers().await;
        for peer in peers {
            // Lazily populate peer display/permission info if not yet cached.
            let is_cached = self
                .inner
                .peer_info_cache
                .read()
                .expect("peer info cache lock")
                .contains_key(&peer.node_id);
            if !is_cached && peer.negotiated_caps.supports(cap::DEVICE_INFO) {
                if let Ok(info) = self
                    .inner
                    .call_peer_rpc::<(), DeviceInfoSnapshot>(
                        &peer,
                        Some(cap::DEVICE_INFO),
                        msg_type::DEVICE_GET_INFO,
                        &(),
                        Duration::from_secs(2),
                    )
                    .await
                {
                    if self.inner.cache_initial_peer_info(peer.node_id, info) {
                        self.inner
                            .known_peers
                            .remember(self.inner.peer_to_summary(&peer));
                        self.inner.kvm_bridge.refresh_topology_peers_only().await;
                    }
                }
            }
            devices.push(self.inner.peer_to_summary(&peer));
        }

        Ok(ListDevicesResponse {
            self_node_id: self.inner.mesh.local_node_id(),
            kvm_active_target: self.inner.kvm.active_target(),
            devices,
        })
    }

    async fn get_config(&self, req: GetConfigRequest) -> Result<GetConfigResponse, LanxError> {
        match self.inner.resolve_device(&req.device).await? {
            ResolvedDevice::Local(_) => self.inner.get_config_local(req),
            ResolvedDevice::Remote(peer) => {
                let mut remote_req = req;
                remote_req.device = "self".to_string();
                self.inner
                    .call_peer_rpc(
                        &peer,
                        Some(cap::AGENT_CONFIG),
                        msg_type::AGENT_GET_CONFIG,
                        &remote_req,
                        DEFAULT_RPC_TIMEOUT,
                    )
                    .await
            }
        }
    }

    async fn patch_config(
        &self,
        req: PatchConfigRequest,
    ) -> Result<PatchConfigResponse, LanxError> {
        match self.inner.resolve_device(&req.device).await? {
            ResolvedDevice::Local(_) => self.inner.patch_config_local(req).await,
            ResolvedDevice::Remote(peer) => {
                let mut remote_req = req;
                remote_req.device = "self".to_string();
                self.inner
                    .call_peer_rpc(
                        &peer,
                        Some(cap::AGENT_CONFIG),
                        msg_type::AGENT_PATCH_CONFIG,
                        &remote_req,
                        DEFAULT_RPC_TIMEOUT,
                    )
                    .await
            }
        }
    }

    async fn tail_input_events(
        &self,
        req: TailInputEventsRequest,
    ) -> Result<TailInputEventsResponse, LanxError> {
        match self.inner.resolve_device(&req.source_device).await? {
            ResolvedDevice::Local(_) => self.inner.tail_input_events_local(req).await,
            ResolvedDevice::Remote(peer) => {
                let mut remote_req = req;
                remote_req.source_device = "self".to_string();
                if let Some(target_sel) = remote_req.target_device.as_deref() {
                    if let Ok(resolved) = self.inner.resolve_device(target_sel).await {
                        remote_req.target_device = Some(resolved.node_id().to_string());
                    }
                }
                let wait_extra = Duration::from_millis(remote_req.wait_ms.min(15_000))
                    + Duration::from_secs(5);
                self.inner
                    .call_peer_rpc(
                        &peer,
                        Some(cap::KVM_TELEMETRY),
                        msg_type::AGENT_TAIL_TELEMETRY,
                        &remote_req,
                        wait_extra,
                    )
                    .await
            }
        }
    }

    async fn send_file(&self, req: SendFileRequest) -> Result<SendFileResponse, LanxError> {
        self.inner.send_file_impl(req).await
    }

    async fn upload_file_bytes(
        &self,
        target_device: String,
        file_name: String,
        dest_subpath: Option<String>,
        bytes: Vec<u8>,
    ) -> Result<SendFileResponse, LanxError> {
        let safe_name = sanitize_rel_path(&file_name)?;
        let clean_name = safe_name.to_string_lossy().replace('\\', "/");
        let resolved = self.inner.resolve_device(&target_device).await?;
        let (cfg, _) = self.inner.config_store.snapshot();

        match resolved {
            ResolvedDevice::Local(local_id) => {
                let started = Instant::now();
                let transfer_id = TransferId::new_random();
                let base_dir = crate::transfer::expand_download_dir(&cfg.transfer.download_dir);
                let rel_full = match &dest_subpath {
                    Some(sub) if !sub.trim().is_empty() => {
                        sanitize_rel_path(sub.trim())?.join(&safe_name)
                    }
                    _ => safe_name,
                };
                let raw_dest = base_dir.join(rel_full);
                if let Some(parent) = raw_dest.parent() {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(LanxError::Io)?;
                }
                let final_dest =
                    crate::transfer::resolve_conflict_path(&raw_dest, cfg.transfer.conflict_policy)?;
                tokio::fs::write(&final_dest, &bytes)
                    .await
                    .map_err(LanxError::Io)?;
                let digest = blake3::hash(&bytes).to_hex().to_string();
                let total_bytes = bytes.len() as u64;
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let saved = final_dest.to_string_lossy().into_owned();
                self.inner.transfer_mgr.upsert_progress(TransferProgress {
                    transfer_id,
                    direction: lanx_proto::rpc::TransferDirection::Send,
                    source_device: local_id,
                    target_device: local_id,
                    status: TransferStatus::Completed,
                    files_count: 1,
                    bytes_transferred: total_bytes,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps: 0.0,
                    saved_paths: vec![saved.clone()],
                    blake3: vec![digest.clone()],
                    error: None,
                });
                Ok(SendFileResponse {
                    transfer_id,
                    status: TransferStatus::Completed,
                    files_count: 1,
                    total_bytes,
                    elapsed_ms,
                    throughput_mbps: 0.0,
                    saved_paths: vec![saved],
                    blake3: vec![digest],
                })
            }
            ResolvedDevice::Remote(target_peer) => {
                let transfer_id = TransferId::new_random();
                let chunk_size = cfg.transfer.chunk_size_bytes;
                let offer = FileOfferRequest {
                    transfer_id,
                    files: vec![lanx_proto::rpc::FileManifestEntry {
                        idx: 0,
                        rel_path: clean_name.clone(),
                        size: bytes.len() as u64,
                    }],
                    chunk_size,
                    dest_subpath,
                };
                let accept: FileAcceptResponse = self
                    .inner
                    .call_peer_rpc(
                        &target_peer,
                        Some(cap::FILE_STREAM),
                        msg_type::FILE_OFFER,
                        &offer,
                        DEFAULT_RPC_TIMEOUT,
                    )
                    .await?;
                let ticket: [u8; 32] = accept.bulk_ticket.try_into().map_err(|_| {
                    LanxError::rpc(
                        error_code::TRANSFER_FAILED,
                        "remote file.accept returned invalid bulk_ticket length",
                    )
                })?;
                self.inner
                    .transfer_mgr
                    .stream_bytes_to_peer(
                        target_peer.node_id,
                        transfer_id,
                        ticket,
                        clean_name,
                        bytes,
                        chunk_size,
                    )
                    .await
            }
        }
    }

    async fn list_transfers(&self) -> Result<Vec<TransferProgress>, LanxError> {
        Ok(self.inner.transfer_mgr.list_transfers())
    }

    async fn clipboard(&self, req: ClipboardRequest) -> Result<ClipboardResponse, LanxError> {
        let resolved = self.inner.resolve_device(&req.device).await?;
        let target_id = resolved.node_id();

        match req.action {
            ClipboardAction::Get => {
                let pref = match req.format {
                    ClipboardApiFormat::Text => Some(ClipboardFormat::Text),
                    ClipboardApiFormat::ImagePngBase64 => Some(ClipboardFormat::ImagePng),
                };
                let payload = match resolved {
                    ResolvedDevice::Local(_) => self.inner.platform.clipboard_get(pref).await?,
                    ResolvedDevice::Remote(peer) => {
                        let req_cap = match req.format {
                            ClipboardApiFormat::Text => cap::CLIPBOARD_TEXT,
                            ClipboardApiFormat::ImagePngBase64 => cap::CLIPBOARD_IMAGE,
                        };
                        self.inner
                            .call_peer_rpc(
                                &peer,
                                Some(req_cap),
                                msg_type::CLIP_GET,
                                &ClipGetRpcRequest {
                                    preferred_format: pref,
                                },
                                DEFAULT_RPC_TIMEOUT,
                            )
                            .await?
                    }
                };
                Ok(payload_to_response(target_id, payload))
            }
            ClipboardAction::Set => {
                let content_str = req.content.ok_or_else(|| {
                    LanxError::invalid_request("clipboard set requires 'content'")
                })?;
                let payload = match req.format {
                    ClipboardApiFormat::Text => ClipboardPayload::from_text(content_str),
                    ClipboardApiFormat::ImagePngBase64 => {
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(&content_str)
                            .map_err(|e| {
                                LanxError::invalid_request(format!("invalid base64 PNG: {e}"))
                            })?;
                        ClipboardPayload::from_png(decoded)
                    }
                };

                let applied_payload = match resolved {
                    ResolvedDevice::Local(_) => {
                        let (cfg, _) = self.inner.config_store.snapshot();
                        self.inner
                            .clipboard_sync
                            .set_local_and_maybe_push(
                                self.inner.platform.as_ref(),
                                self.inner.mesh.as_ref(),
                                payload.clone(),
                                &cfg,
                            )
                            .await?;
                        let _ = self.inner.events_tx.send(GatewayEvent::ClipboardUpdated {
                            device: target_id,
                            format: req.format,
                            byte_len: payload.data.len(),
                            blake3: payload.blake3_hex(),
                        });
                        payload
                    }
                    ResolvedDevice::Remote(peer) => {
                        let req_cap = match payload.format {
                            ClipboardFormat::Text => cap::CLIPBOARD_TEXT,
                            ClipboardFormat::ImagePng => cap::CLIPBOARD_IMAGE,
                        };
                        self.inner
                            .call_peer_rpc(
                                &peer,
                                Some(req_cap),
                                msg_type::CLIP_SET,
                                &payload,
                                DEFAULT_RPC_TIMEOUT,
                            )
                            .await?
                    }
                };
                Ok(payload_to_response(target_id, applied_payload))
            }
        }
    }

    async fn screenshot(&self, req: ScreenshotRequest) -> Result<ScreenshotData, LanxError> {
        let save_path = req.save_to_local_path.clone();
        let data = match self.inner.resolve_device(&req.device).await? {
            ResolvedDevice::Local(_) => {
                self.inner
                    .screenshot_local(req.display_index, req.max_width)
                    .await?
            }
            ResolvedDevice::Remote(peer) => {
                let mut remote_req = req;
                remote_req.device = "self".to_string();
                remote_req.save_to_local_path = None;
                self.inner
                    .call_peer_rpc(
                        &peer,
                        Some(cap::AGENT_SCREENSHOT),
                        msg_type::AGENT_SCREENSHOT,
                        &remote_req,
                        DEFAULT_RPC_TIMEOUT,
                    )
                    .await?
            }
        };

        if let Some(local_path) = save_path {
            if !local_path.trim().is_empty() {
                let p = Path::new(&local_path);
                if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(LanxError::Io)?;
                }
                tokio::fs::write(p, &data.png_bytes)
                    .await
                    .map_err(LanxError::Io)?;
            }
        }

        Ok(data)
    }

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError> {
        match self.inner.resolve_device(&req.device).await? {
            ResolvedDevice::Local(_) => self.inner.exec_cmd_local(req).await,
            ResolvedDevice::Remote(peer) => {
                let timeout = Duration::from_millis(req.timeout_ms.clamp(1, 300_000))
                    + Duration::from_secs(5);
                let mut remote_req = req;
                remote_req.device = "self".to_string();
                self.inner
                    .call_peer_rpc(
                        &peer,
                        Some(cap::AGENT_EXEC),
                        msg_type::AGENT_EXEC,
                        &remote_req,
                        timeout,
                    )
                    .await
            }
        }
    }

    async fn inject_input(
        &self,
        req: InputInjectRequest,
    ) -> Result<InputInjectResponse, LanxError> {
        self.inner.inject_input_impl(req).await
    }

    async fn set_kvm_focus(&self, req: KvmFocusRequest) -> Result<KvmFocusResponse, LanxError> {
        let resolved = self.inner.resolve_device(&req.target_device).await?;
        let target_opt = match resolved {
            ResolvedDevice::Local(_) => None,
            ResolvedDevice::Remote(peer) => Some(PeerTargetInfo {
                node_id: peer.node_id,
                device_name: peer.device_name,
                platform: peer.platform,
            }),
        };
        let active_target = self.inner.kvm_bridge.switch_focus(target_opt).await?;
        Ok(KvmFocusResponse { active_target })
    }

    fn subscribe_gateway_events(&self) -> broadcast::Receiver<GatewayEvent> {
        self.inner.events_tx.subscribe()
    }
}

fn payload_to_response(device: NodeId, payload: ClipboardPayload) -> ClipboardResponse {
    let byte_len = payload.data.len();
    let blake3 = payload.blake3_hex();
    let (format, content) = match payload.format {
        ClipboardFormat::Text => (
            ClipboardApiFormat::Text,
            String::from_utf8_lossy(&payload.data).into_owned(),
        ),
        ClipboardFormat::ImagePng => (
            ClipboardApiFormat::ImagePngBase64,
            base64::engine::general_purpose::STANDARD.encode(&payload.data),
        ),
    };
    ClipboardResponse {
        device,
        format,
        content,
        byte_len,
        blake3,
    }
}
