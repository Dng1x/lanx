use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::caps::Capability;
use crate::config::{
    AudioConfig, PeerPolicyConfig, PowerConfig, ScreenRect, TopologyConfig, VfsMountConfig,
};
use crate::id::{NodeId, PlatformKind, TraceId, TransferId};

/// Heartbeat ping payload (`sys.ping`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingPayload {
    pub sent_mono_us: u64,
}

/// Heartbeat pong payload (`sys.pong`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PongPayload {
    pub echo_mono_us: u64,
}

/// Remote user activity notification (`power.keep_awake`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerKeepAwakePayload {
    #[serde(default)]
    pub idle_ms: u64,
    #[serde(default)]
    pub lease_secs: u32,
}

/// Live capability update notification (`sys.caps_update`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapsUpdatePayload {
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

/// Display geometry reported by a node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub index: u32,
    #[serde(default)]
    pub name: String,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub logical_width: u32,
    #[serde(default)]
    pub logical_height: u32,
    #[serde(default = "default_scale_factor")]
    pub scale_factor: f64,
    #[serde(default)]
    pub x: i32,
    #[serde(default)]
    pub y: i32,
    #[serde(default)]
    pub is_primary: bool,
}

fn default_scale_factor() -> f64 {
    1.0
}

/// OS-specific privilege / permission status (e.g. macOS TCC, Android `/dev/uhid`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessibility: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_recording: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uhid_available: Option<bool>,
}

/// Full local or remote device information snapshot (`device.info`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfoSnapshot {
    pub node_id: NodeId,
    pub device_name: String,
    #[serde(default)]
    pub platform: PlatformKind,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub displays: Vec<DisplayInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<u8>,
    #[serde(default)]
    pub local_ips: Vec<String>,
    #[serde(default)]
    pub permissions: PermissionsStatus,
}

/// Peer connection status in `list_devices`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerStatus {
    Connected,
    Connecting,
    Disconnected,
}

impl Default for PeerStatus {
    fn default() -> Self {
        Self::Connected
    }
}

/// Per-device entry returned by `list_devices` and `GET /api/v1/devices`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub node_id: NodeId,
    pub device_name: String,
    pub platform: PlatformKind,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default)]
    pub status: PeerStatus,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    #[serde(default)]
    pub udp_fastpath_active: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub displays: Vec<DisplayInfo>,
    #[serde(default)]
    pub permissions: PermissionsStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedDeviceInfo {
    pub node_id: NodeId,
    pub device_name: String,
    pub platform: PlatformKind,
    pub os_version: String,
    pub app_version: String,
    pub addrs: Vec<String>,
    pub status: PeerStatus,
    pub is_self: bool,
    pub rtt_us: Option<u64>,
    pub udp_fastpath_active: bool,
    pub displays: Vec<DisplayInfo>,
    pub capabilities: Vec<String>,
    pub last_seen_unix_ms: Option<u64>,
    pub policy: PeerPolicyConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountRuntimeState {
    Mounted,
    Disabled,
    DriveInUse,
    WinFspUnavailable,
    Unsupported,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedMountStatus {
    pub device: String,
    pub drive: String,
    pub label: String,
    pub enabled: bool,
    pub state: MountRuntimeState,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub command: Option<String>,
    pub expected_command: Option<String>,
    pub in_sync: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManageOverviewResponse {
    pub local_node_id: NodeId,
    pub local_device_name: String,
    pub app_version: String,
    pub config_generation: u64,
    pub kvm_enabled: bool,
    pub kvm_active_target: String,
    pub topology: TopologyConfig,
    pub devices: Vec<ManagedDeviceInfo>,
    pub mounts: Vec<ManagedMountStatus>,
    pub available_drives: Vec<String>,
    pub vfs_enabled: bool,
    pub autostart: AutostartStatus,
    pub power: PowerConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TopologyApplyMode {
    Neighbors,
    Screens,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyTopologyRequest {
    pub mode: TopologyApplyMode,
    #[serde(default)]
    pub neighbors: BTreeMap<String, String>,
    #[serde(default)]
    pub screens: Vec<ScreenRect>,
    #[serde(default = "default_true")]
    pub sync_remote: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteSyncResult {
    pub device: String,
    pub node_id: Option<NodeId>,
    pub synced: bool,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyTopologyResponse {
    pub config_generation: u64,
    pub topology: TopologyConfig,
    pub remote_results: Vec<RemoteSyncResult>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdatePeerPolicyRequest {
    pub device: String,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub kvm_enabled: Option<bool>,
    #[serde(default)]
    pub clipboard_enabled: Option<bool>,
    #[serde(default)]
    pub keep_awake_enabled: Option<bool>,
    #[serde(default)]
    pub rename_to: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdatePeerPolicyResponse {
    pub config_generation: u64,
    pub peer_key: String,
    pub policy: PeerPolicyConfig,
    pub renamed_remote: Option<RemoteSyncResult>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyMountsRequest {
    pub mounts: Vec<VfsMountConfig>,
    #[serde(default)]
    pub vfs_enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyMountsResponse {
    pub config_generation: u64,
    pub vfs_enabled: bool,
    pub mounts: Vec<ManagedMountStatus>,
    pub available_drives: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenMountRequest {
    pub drive: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SetAutostartRequest {
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdbConnectedDevice {
    pub serial: String,
    pub state: String,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdbMdnsService {
    pub instance: String,
    pub service_type: String,
    pub addr: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidAdbStatusResponse {
    pub adb_available: bool,
    pub adb_path: Option<String>,
    pub adb_version: Option<String>,
    pub adb_supported: bool,
    pub adb_error: Option<String>,
    pub binary_path: Option<String>,
    pub binary_available: bool,
    pub connected_devices: Vec<AdbConnectedDevice>,
    pub mdns_services: Vec<AdbMdnsService>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidAdbPairRequest {
    pub addr: String,
    pub code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidAdbPairResponse {
    pub ok: bool,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AndroidAdbWakeRequest {
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub push_binary: bool,
    #[serde(default)]
    pub sync_config: bool,
    #[serde(default)]
    pub neighbor_top: Option<String>,
    #[serde(default)]
    pub assign_drive: Option<String>,
    #[serde(default)]
    pub drive_label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidAdbWakeResponse {
    pub ok: bool,
    pub serial: Option<String>,
    pub device_name: Option<String>,
    pub pid: Option<u32>,
    pub mesh_online: bool,
    pub node_id: Option<NodeId>,
    pub steps: Vec<String>,
    pub message: String,
}

/// `GET /api/v1/health` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub node_id: NodeId,
    pub app_version: String,
    pub uptime_ms: u64,
}

/// Tool 1: `list_devices` request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDevicesRequest {
    #[serde(default)]
    pub include_disconnected_cached: bool,
}

/// Tool 1: `list_devices` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListDevicesResponse {
    pub self_node_id: NodeId,
    pub kvm_active_target: String,
    pub devices: Vec<DeviceSummary>,
}

/// Tool 2: `get_config` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetConfigRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
}

impl Default for GetConfigRequest {
    fn default() -> Self {
        Self {
            device: default_device_self(),
            section: None,
            redact_secrets: true,
        }
    }
}

/// Tool 2: `get_config` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GetConfigResponse {
    pub device: NodeId,
    pub generation: u64,
    pub config: serde_json::Value,
}

/// Tool 3: `patch_config` request (RFC 7396 JSON Merge Patch).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PatchConfigRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub patch: serde_json::Value,
    #[serde(default)]
    pub dry_run: bool,
}

/// Tool 3: `patch_config` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PatchConfigResponse {
    pub device: NodeId,
    pub applied: bool,
    pub generation: u64,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub rekey_triggered: bool,
    pub effective_config: serde_json::Value,
}

/// Telemetry event category for `tail_input_events`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryEventKind {
    MouseMove,
    MouseButton,
    MouseScroll,
    Key,
    ScreenSwitch,
    Panic,
}

/// Local raw capture portion of `InputTelemetryRecord` (`PROTOCOL.md §6.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CaptureTelemetry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dx_raw: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dy_raw: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dt_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_counts_per_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hid_page: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hid_usage: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    #[serde(default)]
    pub mods_raw: u16,
}

/// Curve & hotkey transformation portion of `InputTelemetryRecord` (`PROTOCOL.md §6.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TransformTelemetry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_gain: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dx_out: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dy_out: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rem_x: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rem_y: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hid_usage_out: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mods_out: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name_out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_hotkey_rule: Option<String>,
}

/// Remote OS injection acknowledgement portion of `InputTelemetryRecord`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteInjectTelemetry {
    #[serde(default)]
    pub ack_received: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_est_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_way_est_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_after: Option<[i32; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clamped_edge: Option<String>,
    #[serde(default)]
    pub ok: bool,
}

/// Paired capture + transform + remote injection record (`PROTOCOL.md §6.3`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InputTelemetryRecord {
    pub seq: u64,
    pub trace_id: TraceId,
    pub timestamp_ms: u64,
    pub source_device: NodeId,
    pub target_device: NodeId,
    #[serde(default)]
    pub synthetic: bool,
    pub kind: TelemetryEventKind,
    #[serde(default)]
    pub capture: CaptureTelemetry,
    #[serde(default)]
    pub transform: TransformTelemetry,
    #[serde(default)]
    pub remote_inject: RemoteInjectTelemetry,
}

/// Aggregate telemetry stats returned alongside `tail_input_events`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub event_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_applied_gain: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_applied_gain: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_one_way_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_one_way_us: Option<u64>,
    #[serde(default)]
    pub ack_loss_rate: f64,
    #[serde(default)]
    pub matched_hotkey_rules: BTreeMap<String, usize>,
}

/// Tool 4: `tail_input_events` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailInputEventsRequest {
    #[serde(default = "default_device_self")]
    pub source_device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device: Option<String>,
    #[serde(default = "default_wait_ms")]
    pub wait_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_seq: Option<u64>,
    #[serde(default = "default_max_events")]
    pub max_events: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<TelemetryEventKind>,
}

impl Default for TailInputEventsRequest {
    fn default() -> Self {
        Self {
            source_device: default_device_self(),
            target_device: None,
            wait_ms: default_wait_ms(),
            since_seq: None,
            max_events: default_max_events(),
            kinds: Vec::new(),
        }
    }
}

/// Tool 4: `tail_input_events` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TailInputEventsResponse {
    pub next_seq: u64,
    pub events: Vec<InputTelemetryRecord>,
    pub summary: TelemetrySummary,
}

/// File manifest entry inside `file.offer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifestEntry {
    pub idx: u32,
    pub rel_path: String,
    pub size: u64,
}

/// Peer-to-peer `file.offer` Control request (`PROTOCOL.md §5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOfferRequest {
    pub transfer_id: TransferId,
    pub files: Vec<FileManifestEntry>,
    #[serde(default = "default_chunk_size")]
    pub chunk_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_subpath: Option<String>,
}

/// Peer-to-peer `file.accept` Control response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAcceptResponse {
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes")]
    pub bulk_ticket: Vec<u8>,
    #[serde(default)]
    pub dest_paths: Vec<String>,
}

/// Peer-to-peer `file.complete` Control notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCompleteNotice {
    pub transfer_id: TransferId,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub saved_paths: Vec<String>,
    #[serde(default)]
    pub blake3: Vec<String>,
}

/// Peer-to-peer `file.cancel` Control notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCancelNotice {
    pub transfer_id: TransferId,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferDirection {
    Send,
    Receive,
}

/// Transfer progress & history snapshot returned by `GET /api/v1/transfers` and WS events.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: TransferId,
    pub direction: TransferDirection,
    pub source_device: NodeId,
    pub target_device: NodeId,
    pub status: TransferStatus,
    pub files_count: usize,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub throughput_mbps: f64,
    #[serde(default)]
    pub saved_paths: Vec<String>,
    #[serde(default)]
    pub blake3: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Tool 5: `send_file` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendFileRequest {
    #[serde(default = "default_device_self")]
    pub source_device: String,
    pub target_device: String,
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_subpath: Option<String>,
    #[serde(default = "default_true")]
    pub wait_for_completion: bool,
}

/// Tool 5: `send_file` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SendFileResponse {
    pub transfer_id: TransferId,
    pub status: TransferStatus,
    pub files_count: usize,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub throughput_mbps: f64,
    #[serde(default)]
    pub saved_paths: Vec<String>,
    #[serde(default)]
    pub blake3: Vec<String>,
}

/// Clipboard wire/internal content format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardFormat {
    Text,
    ImagePng,
}

impl Default for ClipboardFormat {
    fn default() -> Self {
        Self::Text
    }
}

/// Wire payload for `clip.get` response, `clip.set` request, and `clip.push` broadcast.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardPayload {
    pub format: ClipboardFormat,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub blake3_hash: Vec<u8>,
}

impl ClipboardPayload {
    pub fn from_text(text: impl Into<String>) -> Self {
        let data = text.into().into_bytes();
        let hash = blake3::hash(&data).as_bytes().to_vec();
        Self {
            format: ClipboardFormat::Text,
            data,
            blake3_hash: hash,
        }
    }

    pub fn from_png(png_bytes: Vec<u8>) -> Self {
        let hash = blake3::hash(&png_bytes).as_bytes().to_vec();
        Self {
            format: ClipboardFormat::ImagePng,
            data: png_bytes,
            blake3_hash: hash,
        }
    }

    pub fn blake3_hex(&self) -> String {
        hex::encode(&self.blake3_hash)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClipboardAction {
    Get,
    Set,
}

/// Tool 6 API format string (`"text"` or `"image_png_base64"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardApiFormat {
    Text,
    ImagePngBase64,
}

impl Default for ClipboardApiFormat {
    fn default() -> Self {
        Self::Text
    }
}

/// Tool 6: `clipboard` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub action: ClipboardAction,
    #[serde(default)]
    pub format: ClipboardApiFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Tool 6: `clipboard` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardResponse {
    pub device: NodeId,
    pub format: ClipboardApiFormat,
    pub content: String,
    pub byte_len: usize,
    pub blake3: String,
}

/// Tool 7: `screenshot` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    #[serde(default)]
    pub display_index: u32,
    #[serde(default = "default_screenshot_max_width")]
    pub max_width: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_to_local_path: Option<String>,
}

impl Default for ScreenshotRequest {
    fn default() -> Self {
        Self {
            device: default_device_self(),
            display_index: 0,
            max_width: default_screenshot_max_width(),
            save_to_local_path: None,
        }
    }
}

/// Captured screenshot bytes plus native/logical coordinate metadata (`PROTOCOL.md §8.2`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScreenshotData {
    pub device: NodeId,
    pub native_width: u32,
    pub native_height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub scale_factor: f64,
    pub image_width: u32,
    pub image_height: u32,
    #[serde(with = "serde_bytes")]
    pub png_bytes: Vec<u8>,
}

/// Tool 8: `exec_cmd` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub cmd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_exec_timeout_ms")]
    pub timeout_ms: u64,
}

/// Tool 8: `exec_cmd` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    pub device: NodeId,
    pub exit_code: i32,
    #[serde(default)]
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    #[serde(default)]
    pub truncated: bool,
}

/// Mouse button name for `inject_input`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MouseButtonKind {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

impl Default for MouseButtonKind {
    fn default() -> Self {
        Self::Left
    }
}

impl MouseButtonKind {
    pub fn to_wire_u8(self) -> u8 {
        match self {
            Self::Left => 1,
            Self::Right => 2,
            Self::Middle => 3,
            Self::Back => 4,
            Self::Forward => 5,
        }
    }

    pub fn from_wire_u8(v: u8) -> Self {
        match v {
            2 => Self::Right,
            3 => Self::Middle,
            4 => Self::Back,
            5 => Self::Forward,
            _ => Self::Left,
        }
    }
}

/// Operation kind inside `InputInjectStep`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputInjectOp {
    MoveRel,
    MoveAbs,
    Click,
    Button,
    Scroll,
    KeyChord,
    KeyTap,
    Text,
    WaitMs,
}

/// Single step in Tool 9 (`inject_input`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputInjectStep {
    pub op: InputInjectOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dx: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dy: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    #[serde(default)]
    pub normalized: bool,
    #[serde(default)]
    pub button: MouseButtonKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chord: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
}

/// Tool 9: `inject_input` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputInjectRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    #[serde(default)]
    pub route_via_kvm: bool,
    pub steps: Vec<InputInjectStep>,
}

/// Tool 9: `inject_input` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputInjectResponse {
    pub device: NodeId,
    pub steps_executed: usize,
    #[serde(default)]
    pub trace_ids: Vec<TraceId>,
    pub elapsed_us: u64,
}

/// `POST /api/v1/kvm/focus` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvmFocusRequest {
    pub target_device: String,
}

/// `POST /api/v1/kvm/focus` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvmFocusResponse {
    pub active_target: String,
}

/// Real-time events broadcast over `GET /api/v1/ws` (`PROTOCOL.md §8.3`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data")]
pub enum GatewayEvent {
    #[serde(rename = "peer.updated")]
    PeerUpdated(DeviceSummary),
    #[serde(rename = "config.updated")]
    ConfigUpdated {
        device: NodeId,
        generation: u64,
        changed_paths: Vec<String>,
    },
    #[serde(rename = "transfer.progress")]
    TransferProgress(TransferProgress),
    #[serde(rename = "clipboard.updated")]
    ClipboardUpdated {
        device: NodeId,
        format: ClipboardApiFormat,
        byte_len: usize,
        blake3: String,
    },
    #[serde(rename = "kvm.focus_changed")]
    KvmFocusChanged { active_target: String },
    #[serde(rename = "telemetry.input")]
    TelemetryInput(InputTelemetryRecord),
}

impl GatewayEvent {
    /// Returns the topic name used by WebSocket subscription filters.
    pub fn topic(&self) -> &'static str {
        match self {
            Self::PeerUpdated(_) => "peer.updated",
            Self::ConfigUpdated { .. } => "config.updated",
            Self::TransferProgress(_) => "transfer.progress",
            Self::ClipboardUpdated { .. } => "clipboard.updated",
            Self::KvmFocusChanged { .. } => "kvm.focus_changed",
            Self::TelemetryInput(_) => "telemetry.input",
        }
    }
}

fn default_device_self() -> String {
    "self".to_string()
}

fn default_true() -> bool {
    true
}

fn default_wait_ms() -> u64 {
    1500
}

fn default_max_events() -> usize {
    100
}

fn default_chunk_size() -> usize {
    262_144
}

fn default_screenshot_max_width() -> u32 {
    1920
}

fn default_exec_timeout_ms() -> u64 {
    30_000
}

/// Metadata for a filesystem entry addressed by a normalized virtual path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub created_unix_ms: u64,
    pub modified_unix_ms: u64,
    pub readonly: bool,
    pub is_virtual: bool,
}

fn vfs_root() -> String {
    "/".to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsStatRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsStatResponse {
    pub entry: VfsEntry,
    pub cached_offline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsListRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    #[serde(default = "vfs_root")]
    pub path: String,
    #[serde(default)]
    pub include_hidden: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsListResponse {
    pub path: String,
    pub entries: Vec<VfsEntry>,
    pub cached_offline: bool,
    pub cached_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsReadRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    pub length: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsReadResponse {
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub eof: bool,
    pub total_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsWriteRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    #[serde(default)]
    pub create: bool,
    #[serde(default)]
    pub truncate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsWriteResponse {
    pub bytes_written: u64,
    pub new_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsTruncateRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub path: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsTruncateResponse {
    pub new_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsMkdirRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsMkdirResponse {
    pub entry: VfsEntry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsRenameRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub from_path: String,
    pub to_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsRenameResponse {
    pub entry: VfsEntry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDeleteRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub permanent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDeleteResponse {
    pub deleted: bool,
    pub trashed_to: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsSearchRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    #[serde(default = "vfs_root")]
    pub path: String,
    pub query: Option<String>,
    pub extension: Option<String>,
    #[serde(default)]
    pub max_results: u32,
    pub modified_after_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsSearchResponse {
    pub entries: Vec<VfsEntry>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsRecentRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
    #[serde(default)]
    pub limit: u32,
    #[serde(default)]
    pub max_depth: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsRecentResponse {
    pub entries: Vec<VfsEntry>,
    pub generated_at_unix_ms: u64,
    pub cached_offline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDiskUsageRequest {
    #[serde(default = "default_device_self")]
    pub device: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDiskUsageResponse {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub cached_offline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsTransferRequest {
    pub source_device: String,
    pub source_path: String,
    pub target_device: String,
    pub target_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsTransferResponse {
    pub source_device: NodeId,
    pub target_device: NodeId,
    pub source_path: String,
    pub target_path: String,
    pub bytes_transferred: u64,
    pub blake3: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioControlAction {
    Start,
    Renew,
    Stop,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioControlRequest {
    pub action: AudioControlAction,
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub frame_ms: u16,
    pub mute_local_speaker: bool,
    #[serde(default)]
    pub lease_secs: u16,
    /// Start/Renew policy for unexpected loss of the receiver or lease.
    #[serde(default)]
    pub mute_on_disconnect: bool,
    /// Stop distinguishes receiver shutdown from intentionally releasing audio.
    #[serde(default)]
    pub mute_system_now: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioControlResponse {
    pub active: bool,
    pub capturing: bool,
    pub muted_local_speaker: bool,
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioPeerStreamState {
    Inactive,
    Connecting,
    Streaming,
    Silent,
    Unsupported,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedAudioPeerStatus {
    pub node_id: NodeId,
    pub device_name: String,
    pub platform: PlatformKind,
    pub online: bool,
    pub udp_fastpath_active: bool,
    pub rtt_us: Option<u64>,
    pub capture_supported: bool,
    pub audio_enabled: bool,
    pub audio_volume: u16,
    pub audio_muted: bool,
    pub audio_mute_remote_speaker: bool,
    #[serde(default = "default_true")]
    pub audio_mute_remote_on_disconnect: bool,
    pub stream_state: AudioPeerStreamState,
    pub active_gain_percent: u16,
    pub peak_level: f32,
    pub buffer_ms: u16,
    pub packets_rx: u64,
    pub packets_lost: u64,
    pub loss_percent: f32,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManageAudioOverviewResponse {
    pub config: AudioConfig,
    pub playback_supported: bool,
    pub playback_active: bool,
    pub output_device_name: Option<String>,
    pub playback_error: Option<String>,
    pub active_streams: usize,
    pub kvm_active_target: String,
    pub peers: Vec<ManagedAudioPeerStatus>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateAudioConfigRequest {
    pub enabled: Option<bool>,
    pub master_volume: Option<u16>,
    pub master_muted: Option<bool>,
    pub target_buffer_ms: Option<u16>,
    pub follow_kvm_focus: Option<bool>,
    pub unfocused_duck_percent: Option<u8>,
    pub duck_when_local_focused: Option<bool>,
}

impl UpdateAudioConfigRequest {
    pub fn apply(&self, target: &mut AudioConfig) {
        if let Some(value) = self.enabled {
            target.enabled = value;
        }
        if let Some(value) = self.master_volume {
            target.master_volume = value;
        }
        if let Some(value) = self.master_muted {
            target.master_muted = value;
        }
        if let Some(value) = self.target_buffer_ms {
            target.target_buffer_ms = value;
        }
        if let Some(value) = self.follow_kvm_focus {
            target.follow_kvm_focus = value;
        }
        if let Some(value) = self.unfocused_duck_percent {
            target.unfocused_duck_percent = value;
        }
        if let Some(value) = self.duck_when_local_focused {
            target.duck_when_local_focused = value;
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateAudioPeerRequest {
    pub device: String,
    pub audio_enabled: Option<bool>,
    pub audio_volume: Option<u16>,
    pub audio_muted: Option<bool>,
    pub audio_mute_remote_speaker: Option<bool>,
    #[serde(default)]
    pub audio_mute_remote_on_disconnect: Option<bool>,
}

impl UpdateAudioPeerRequest {
    pub fn apply(&self, target: &mut PeerPolicyConfig) {
        if let Some(value) = self.audio_enabled {
            target.audio_enabled = value;
        }
        if let Some(value) = self.audio_volume {
            target.audio_volume = value;
        }
        if let Some(value) = self.audio_muted {
            target.audio_muted = value;
        }
        if let Some(value) = self.audio_mute_remote_speaker {
            target.audio_mute_remote_speaker = value;
        }
        if let Some(value) = self.audio_mute_remote_on_disconnect {
            target.audio_mute_remote_on_disconnect = value;
        }
    }
}

#[cfg(test)]
mod audio_tests {
    use super::*;

    #[test]
    fn legacy_audio_control_does_not_request_system_mute() {
        for action in ["start", "renew", "stop"] {
            let payload = rmp_serde::to_vec_named(&serde_json::json!({
                "action": action, "sample_rate_hz": 48000, "channels": 2,
                "frame_ms": 5, "mute_local_speaker": true, "lease_secs": 15
            }))
            .unwrap();
            let request: AudioControlRequest = rmp_serde::from_slice(&payload).unwrap();
            assert!(!request.mute_on_disconnect && !request.mute_system_now);
        }
    }
}
