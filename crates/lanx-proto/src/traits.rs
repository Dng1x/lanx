use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::caps::{cap, CapabilitySet, NegotiatedCaps};
use crate::config::{ConfigError, LanxConfig};
use crate::hid::HidError;
use crate::id::{NodeId, PlatformKind, TraceId};
use crate::kvm_capture::{AtomicKvmGate, CapturedInputEvent, KvmCaptureGuard, NoopCaptureGuard};
use crate::rpc::{
    self, ClipboardFormat, ClipboardPayload, ClipboardRequest, ClipboardResponse,
    DeviceInfoSnapshot, DisplayInfo, ExecRequest, ExecResult, GatewayEvent, GetConfigRequest,
    GetConfigResponse, HealthResponse, InputInjectRequest, InputInjectResponse, InputInjectStep,
    InputTelemetryRecord, KvmFocusRequest, KvmFocusResponse, ListDevicesRequest, ListDevicesResponse,
    PatchConfigRequest, PatchConfigResponse, PeerStatus, ScreenshotData, ScreenshotRequest,
    SendFileRequest, SendFileResponse, TailInputEventsRequest, TailInputEventsResponse,
    TransferProgress,
};
use crate::wire::{
    error_code, AudioFrame, BulkRecord, Envelope, KvmFrame, KvmOp, RpcError, WireError,
};

/// Unified error type shared across `lanx-net`, `lanx-pal`, `lanx-kvm`, `lanx-core`, and `lanx-api`.
#[derive(Debug, Error)]
pub enum LanxError {
    #[error("{}: {}", .0.code, .0.message)]
    Rpc(RpcError),
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("wire codec error: {0}")]
    Wire(#[from] WireError),
    #[error("HID error: {0}")]
    Hid(#[from] HidError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("peer disconnected: {0}")]
    Disconnected(String),
    #[error("{0}")]
    Other(String),
}

impl LanxError {
    pub fn rpc(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Rpc(RpcError::new(code, message))
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::rpc(error_code::INVALID_REQUEST, message)
    }

    pub fn device_not_found(selector: &str) -> Self {
        Self::rpc(
            error_code::DEVICE_NOT_FOUND,
            format!("device '{selector}' not found or not connected"),
        )
    }

    pub fn ambiguous_device(selector: &str, matches: serde_json::Value) -> Self {
        Self::Rpc(
            RpcError::new(
                error_code::AMBIGUOUS_DEVICE,
                format!("device selector '{selector}' matched multiple connected devices"),
            )
            .with_details(matches),
        )
    }

    pub fn capability_unsupported(cap: &str) -> Self {
        Self::rpc(
            error_code::CAPABILITY_UNSUPPORTED,
            format!("peer does not support capability '{cap}'"),
        )
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::rpc(error_code::PERMISSION_DENIED, message)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::rpc(error_code::UNSUPPORTED_MSG, message)
    }

    /// Converts any `LanxError` into a wire/API `RpcError`.
    pub fn to_rpc_error(&self) -> RpcError {
        match self {
            Self::Rpc(e) => e.clone(),
            Self::Config(e) => RpcError::new(error_code::INVALID_CONFIG, e.to_string()),
            Self::Wire(e) => RpcError::new(error_code::INVALID_REQUEST, e.to_string()),
            Self::Hid(e) => RpcError::new(error_code::INVALID_REQUEST, e.to_string()),
            Self::Timeout(msg) => RpcError::new(error_code::TIMEOUT, msg.clone()),
            Self::Disconnected(msg) => RpcError::new(error_code::DEVICE_NOT_FOUND, msg.clone()),
            Self::Io(e) => RpcError::new(error_code::INTERNAL_ERROR, e.to_string()),
            Self::Other(msg) => RpcError::new(error_code::INTERNAL_ERROR, msg.clone()),
        }
    }

    /// Maps this error to an appropriate HTTP status code for `lanx-api`.
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::Config(_) | Self::Hid(_) | Self::Wire(_) => 400,
            Self::Timeout(_) => 504,
            Self::Disconnected(_) => 503,
            Self::Rpc(e) => match e.code.as_str() {
                error_code::INVALID_CONFIG
                | error_code::INVALID_REQUEST
                | error_code::INVALID_PATH
                | error_code::NOT_A_DIRECTORY
                | error_code::IS_A_DIRECTORY => 400,
                error_code::PERMISSION_DENIED
                | error_code::EXEC_DISABLED
                | error_code::READ_ONLY => 403,
                error_code::DEVICE_NOT_FOUND | error_code::FILE_NOT_FOUND => 404,
                error_code::AMBIGUOUS_DEVICE
                | error_code::ALREADY_EXISTS
                | error_code::DIR_NOT_EMPTY => 409,
                error_code::HASH_MISMATCH => 422,
                error_code::UNSUPPORTED_MSG | error_code::CAPABILITY_UNSUPPORTED => 501,
                error_code::TIMEOUT => 504,
                _ => 500,
            },
            Self::Io(_) | Self::Other(_) => 500,
        }
    }
}

/// Snapshot of an active or cached peer connection managed by `MeshTransport`.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerConnectionInfo {
    pub node_id: NodeId,
    pub device_name: String,
    pub platform: PlatformKind,
    pub os_version: String,
    pub app_version: String,
    pub addrs: Vec<String>,
    pub rtt_us: Option<u64>,
    pub udp_fastpath_active: bool,
    pub negotiated_caps: NegotiatedCaps,
    pub status: PeerStatus,
}

/// Control-plane envelope received from a remote peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingEnvelope {
    pub from: NodeId,
    pub envelope: Envelope,
}

/// KVM binary frame received over Fast-Path UDP or Control TCP fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingKvmFrame {
    pub from: NodeId,
    pub frame: KvmFrame,
    pub via_udp: bool,
    pub received_mono_us: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingAudioFrame {
    pub from: NodeId,
    pub frame: AudioFrame,
    pub received_mono_us: u64,
}

/// Asynchronous event stream emitted by `MeshTransport`.
#[derive(Clone, Debug)]
pub enum MeshEvent {
    PeerConnected(PeerConnectionInfo),
    PeerDisconnected(NodeId),
    PeerUpdated(PeerConnectionInfo),
    ControlEnvelope(IncomingEnvelope),
    KvmFrame(IncomingKvmFrame),
    AudioFrame(IncomingAudioFrame),
}

/// Encrypted, isolated Bulk TCP stream for zero-approval streaming file transfers.
#[async_trait]
pub trait BulkStream: Send {
    /// Sends one encrypted `BulkRecord` frame (`FileChunk`, `FileEnd`, or `FileVerified`).
    async fn send_record(&mut self, record: &BulkRecord) -> Result<(), LanxError>;

    /// Reads the next encrypted `BulkRecord` frame, or `Ok(None)` on clean EOF.
    async fn recv_record(&mut self) -> Result<Option<BulkRecord>, LanxError>;

    /// Gracefully shuts down the stream.
    async fn close(&mut self) -> Result<(), LanxError>;
}

/// Split-plane encrypted LAN mesh transport seam (`lanx-net::NetManager` & `mock::InMemoryMesh`).
#[async_trait]
pub trait MeshTransport: Send + Sync {
    fn local_node_id(&self) -> NodeId;

    fn local_capabilities(&self) -> CapabilitySet;

    fn local_addrs(&self) -> Vec<String>;

    async fn connected_peers(&self) -> Vec<PeerConnectionInfo>;

    async fn peer_info(&self, peer: NodeId) -> Option<PeerConnectionInfo>;

    async fn send_control(&self, peer: NodeId, envelope: Envelope) -> Result<(), LanxError>;

    async fn send_audio_frame(&self, _peer: NodeId, _frame: &AudioFrame) -> Result<(), LanxError> {
        Err(LanxError::capability_unsupported(cap::AUDIO_STREAM))
    }

    async fn send_kvm(
        &self,
        peer: NodeId,
        frame: KvmFrame,
        prefer_udp: bool,
    ) -> Result<(), LanxError>;

    /// Registers a one-time `bulk_ticket` on the receiver side and returns a channel that
    /// resolves with the authenticated `BulkStream` once the sender attaches.
    async fn register_bulk_ticket(
        &self,
        peer: NodeId,
        ticket: [u8; 32],
        timeout: Duration,
    ) -> Result<oneshot::Receiver<Box<dyn BulkStream>>, LanxError>;

    /// Opens a fresh `Role::Bulk` TCP connection to `peer` using a previously issued `ticket`.
    async fn open_bulk_stream(
        &self,
        peer: NodeId,
        ticket: [u8; 32],
    ) -> Result<Box<dyn BulkStream>, LanxError>;

    /// Updates locally advertised capabilities and notifies connected peers via `sys.caps_update`.
    async fn update_local_capabilities(&self, caps: CapabilitySet) -> Result<(), LanxError>;

    /// Applies hot-reloaded network/security config (static peers, NIC filters, or `cluster_key` re-key).
    async fn apply_network_config(&self, config: &LanxConfig) -> Result<(), LanxError>;

    /// Subscribes to peer lifecycle, Control envelope, and KVM frame events.
    fn subscribe_events(&self) -> broadcast::Receiver<MeshEvent>;
}

/// Cross-platform OS adapter seam (`lanx-pal::OsPlatform` & `mock::VirtualPlatform`).
#[async_trait]
pub trait PlatformAdapter: Send + Sync {
    fn platform_kind(&self) -> PlatformKind;

    fn audio_capture_supported(&self) -> bool {
        false
    }

    async fn start_audio_capture(
        &self,
        _opts: AudioCaptureOptions,
    ) -> Result<AudioCaptureStart, LanxError> {
        Err(LanxError::capability_unsupported(cap::AUDIO_STREAM))
    }

    async fn user_idle_duration(&self) -> Result<Option<Duration>, LanxError> {
        Ok(None)
    }

    async fn is_on_ac_power(&self) -> Result<Option<bool>, LanxError> {
        Ok(None)
    }

    async fn declare_user_activity(&self, _reason: &str) -> Result<bool, LanxError> {
        Ok(false)
    }

    async fn clear_user_activity(&self) -> Result<(), LanxError> {
        Ok(())
    }

    async fn device_info(
        &self,
        node_id: NodeId,
        device_name: &str,
        app_version: &str,
    ) -> Result<DeviceInfoSnapshot, LanxError>;

    /// Returns the current OS display geometry without querying permissions, battery, or OS metadata.
    /// Adapters without a dedicated geometry query use `device_info` by default.
    async fn displays(&self) -> Result<Vec<DisplayInfo>, LanxError> {
        Ok(self.device_info(NodeId::default(), "", "").await?.displays)
    }

    async fn clipboard_get(
        &self,
        preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError>;

    async fn clipboard_set(&self, payload: ClipboardPayload) -> Result<(), LanxError>;

    async fn screenshot(
        &self,
        display_index: u32,
        max_width: u32,
    ) -> Result<ScreenshotData, LanxError>;

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError>;

    /// Directly injects synthetic input steps into the local OS input subsystem (`route_via_kvm = false`).
    async fn inject_input_steps(
        &self,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError>;

    /// Injects a single `KvmOp` into the local OS and returns the resulting `(cursor_x, cursor_y)`.
    async fn inject_kvm_op(&self, op: &KvmOp) -> Result<(i32, i32), LanxError>;

    /// Starts the native OS low-level KVM capture hook thread (Win32 / macOS).
    /// Platforms without capture (e.g. Android client, VirtualPlatform) return a no-op guard.
    fn start_kvm_capture(
        &self,
        _gate: Arc<AtomicKvmGate>,
        _event_tx: mpsc::UnboundedSender<CapturedInputEvent>,
    ) -> Result<Box<dyn KvmCaptureGuard>, LanxError> {
        Ok(Box::new(NoopCaptureGuard))
    }

    /// Warps the local OS pointer to `(x, y)` in virtual desktop coordinates.
    fn warp_cursor(&self, _x: i32, _y: i32) -> Result<(), LanxError> {
        Ok(())
    }

    /// Locks/hides or releases/shows the local OS cursor during remote KVM sessions.
    fn set_cursor_captured(&self, _captured: bool) -> Result<(), LanxError> {
        Ok(())
    }
}

/// KVM topology, sensitivity curve, hotkey remapping, and telemetry ring seam (`lanx-kvm`).
#[async_trait]
pub trait KvmBackend: Send + Sync {
    fn active_target(&self) -> String;

    fn gate(&self) -> Arc<AtomicKvmGate> {
        Arc::new(AtomicKvmGate::new())
    }

    async fn set_active_target(&self, target: Option<NodeId>) -> Result<String, LanxError>;

    fn apply_config(&self, config: &LanxConfig);

    /// Feeds synthetic `inject_input(route_via_kvm = true)` steps through the KVM curve/remapper
    /// and records paired `InputTelemetryRecord` entries.
    async fn inject_synthetic(
        &self,
        source_device: NodeId,
        target_device: NodeId,
        target_name: &str,
        target_platform: PlatformKind,
        steps: &[InputInjectStep],
    ) -> Result<Vec<TraceId>, LanxError>;

    async fn tail_telemetry(
        &self,
        req: TailInputEventsRequest,
    ) -> Result<TailInputEventsResponse, LanxError>;

    fn record_telemetry(&self, record: InputTelemetryRecord);

    fn subscribe_telemetry(&self) -> broadcast::Receiver<InputTelemetryRecord>;
}

/// Top-level daemon engine control seam consumed by `lanx-api` (REST/WS/MCP) and `bins/lanx`.
#[async_trait]
pub trait EngineControl: Send + Sync {
    async fn manage_audio_overview(&self) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        Err(LanxError::capability_unsupported(cap::AUDIO_STREAM))
    }

    async fn update_audio_config(
        &self,
        _req: rpc::UpdateAudioConfigRequest,
    ) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        Err(LanxError::capability_unsupported(cap::AUDIO_STREAM))
    }

    async fn update_audio_peer(
        &self,
        _req: rpc::UpdateAudioPeerRequest,
    ) -> Result<rpc::ManageAudioOverviewResponse, LanxError> {
        Err(LanxError::capability_unsupported(cap::AUDIO_STREAM))
    }

    async fn manage_overview(&self) -> Result<rpc::ManageOverviewResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_apply_topology(
        &self,
        _req: rpc::ApplyTopologyRequest,
    ) -> Result<rpc::ApplyTopologyResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_update_peer_policy(
        &self,
        _req: rpc::UpdatePeerPolicyRequest,
    ) -> Result<rpc::UpdatePeerPolicyResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_apply_mounts(
        &self,
        _req: rpc::ApplyMountsRequest,
    ) -> Result<rpc::ApplyMountsResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_open_mount(&self, _req: rpc::OpenMountRequest) -> Result<(), LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_get_autostart(&self) -> Result<rpc::AutostartStatus, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_set_autostart(
        &self,
        _req: rpc::SetAutostartRequest,
    ) -> Result<rpc::AutostartStatus, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_android_status(&self) -> Result<rpc::AndroidAdbStatusResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_android_pair(
        &self,
        _req: rpc::AndroidAdbPairRequest,
    ) -> Result<rpc::AndroidAdbPairResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn manage_android_wake(
        &self,
        _req: rpc::AndroidAdbWakeRequest,
    ) -> Result<rpc::AndroidAdbWakeResponse, LanxError> {
        Err(LanxError::unsupported(
            "management operation not implemented",
        ))
    }

    async fn vfs_stat(&self, _req: rpc::VfsStatRequest) -> Result<rpc::VfsStatResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_list(&self, _req: rpc::VfsListRequest) -> Result<rpc::VfsListResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_read(&self, _req: rpc::VfsReadRequest) -> Result<rpc::VfsReadResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_write(
        &self,
        _req: rpc::VfsWriteRequest,
    ) -> Result<rpc::VfsWriteResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_truncate(
        &self,
        _req: rpc::VfsTruncateRequest,
    ) -> Result<rpc::VfsTruncateResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_mkdir(
        &self,
        _req: rpc::VfsMkdirRequest,
    ) -> Result<rpc::VfsMkdirResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_rename(
        &self,
        _req: rpc::VfsRenameRequest,
    ) -> Result<rpc::VfsRenameResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_delete(
        &self,
        _req: rpc::VfsDeleteRequest,
    ) -> Result<rpc::VfsDeleteResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_search(
        &self,
        _req: rpc::VfsSearchRequest,
    ) -> Result<rpc::VfsSearchResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_recent(
        &self,
        _req: rpc::VfsRecentRequest,
    ) -> Result<rpc::VfsRecentResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_disk_usage(
        &self,
        _req: rpc::VfsDiskUsageRequest,
    ) -> Result<rpc::VfsDiskUsageResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn vfs_transfer(
        &self,
        _req: rpc::VfsTransferRequest,
    ) -> Result<rpc::VfsTransferResponse, LanxError> {
        Err(LanxError::unsupported("vfs not implemented"))
    }

    async fn health(&self) -> HealthResponse;

    async fn list_devices(&self, req: ListDevicesRequest) -> Result<ListDevicesResponse, LanxError>;

    async fn get_config(&self, req: GetConfigRequest) -> Result<GetConfigResponse, LanxError>;

    async fn patch_config(&self, req: PatchConfigRequest) -> Result<PatchConfigResponse, LanxError>;

    async fn tail_input_events(
        &self,
        req: TailInputEventsRequest,
    ) -> Result<TailInputEventsResponse, LanxError>;

    async fn send_file(&self, req: SendFileRequest) -> Result<SendFileResponse, LanxError>;

    /// Browser drag-and-drop streaming upload (`POST /api/v1/transfers/upload`).
    async fn upload_file_bytes(
        &self,
        target_device: String,
        file_name: String,
        dest_subpath: Option<String>,
        bytes: Vec<u8>,
    ) -> Result<SendFileResponse, LanxError>;

    async fn list_transfers(&self) -> Result<Vec<TransferProgress>, LanxError>;

    async fn clipboard(&self, req: ClipboardRequest) -> Result<ClipboardResponse, LanxError>;

    async fn screenshot(&self, req: ScreenshotRequest) -> Result<ScreenshotData, LanxError>;

    async fn exec_cmd(&self, req: ExecRequest) -> Result<ExecResult, LanxError>;

    async fn inject_input(&self, req: InputInjectRequest) -> Result<InputInjectResponse, LanxError>;

    async fn set_kvm_focus(&self, req: KvmFocusRequest) -> Result<KvmFocusResponse, LanxError>;

    fn subscribe_gateway_events(&self) -> broadcast::Receiver<GatewayEvent>;
}

#[derive(Clone, Copy, Debug)]
pub struct AudioCaptureOptions {
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub frame_ms: u16,
    pub mute_local_speaker: bool,
}

pub struct AudioCaptureStart {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub guard: Box<dyn AudioCaptureGuard>,
    pub actual_muted_local: bool,
}

pub trait AudioCaptureGuard: Send + Sync {
    fn set_mute_local_speaker(&self, _mute: bool) -> Result<(), LanxError> {
        Ok(())
    }

    /// Mute the system output while capture still suppresses local playback.
    fn mute_system_output(&self) -> Result<(), LanxError> {
        Ok(())
    }

    fn stop(&self);
}
