use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};

use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hid;
use crate::id::PlatformKind;

pub const DEFAULT_PANIC_HOTKEY: &str = "Ctrl+Alt+Shift+Escape";
pub const DEFAULT_MESH_PORT: u16 = 52690;
pub const DEFAULT_LOCAL_API_ADDR: &str = "127.0.0.1:52691";
pub const DEFAULT_CLUSTER_KEY_PLACEHOLDER: &str = "lanx_k1_CHANGE_ME_GENERATED_BY_LANX_INIT";

/// Top-level `lanx` live-reloadable configuration (`config.toml`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanxConfig {
    pub node: NodeConfig,
    pub security: SecurityConfig,
    pub network: NetworkConfig,
    pub transfer: TransferConfig,
    pub clipboard: ClipboardConfig,
    pub kvm: KvmConfig,
    #[serde(default)]
    pub vfs: VfsConfig,
    #[serde(default)]
    pub power: PowerConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peers: BTreeMap<String, PeerPolicyConfig>,
    #[serde(default)]
    pub audio: AudioConfig,
}

impl Default for LanxConfig {
    fn default() -> Self {
        Self {
            node: NodeConfig::default(),
            security: SecurityConfig::default(),
            network: NetworkConfig::default(),
            transfer: TransferConfig::default(),
            clipboard: ClipboardConfig::default(),
            kvm: KvmConfig::default(),
            vfs: VfsConfig::default(),
            power: PowerConfig::default(),
            peers: BTreeMap::new(),
            audio: AudioConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AudioConfig {
    pub enabled: bool,
    pub master_volume: u16,
    pub master_muted: bool,
    pub target_buffer_ms: u16,
    pub follow_kvm_focus: bool,
    pub unfocused_duck_percent: u8,
    pub duck_when_local_focused: bool,
}

impl Default for AudioConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            master_volume: 100,
            master_muted: false,
            target_buffer_ms: 20,
            follow_kvm_focus: false,
            unfocused_duck_percent: 20,
            duck_when_local_focused: false,
        }
    }
}

fn default_audio_volume() -> u16 {
    100
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerPolicyConfig {
    /// Disconnects the peer and blocks automatic reconnect when false.
    pub enabled: bool,
    /// Excludes the peer from KVM switching when false.
    pub kvm_enabled: bool,
    /// Disables automatic clipboard exchange with the peer when false.
    pub clipboard_enabled: bool,
    /// Disables outgoing keep-awake pulses to the peer when false.
    pub keep_awake_enabled: bool,
    #[serde(default)]
    pub audio_enabled: bool,
    #[serde(default = "default_audio_volume")]
    pub audio_volume: u16,
    #[serde(default)]
    pub audio_muted: bool,
    #[serde(default = "default_true")]
    pub audio_mute_remote_speaker: bool,
    #[serde(default = "default_true")]
    pub audio_mute_remote_on_disconnect: bool,
}

impl Default for PeerPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kvm_enabled: true,
            clipboard_enabled: true,
            keep_awake_enabled: true,
            audio_enabled: false,
            audio_volume: default_audio_volume(),
            audio_muted: false,
            audio_mute_remote_speaker: default_true(),
            audio_mute_remote_on_disconnect: default_true(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PowerConfig {
    /// `None` uses the platform default (enabled on Windows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broadcast_activity: Option<bool>,
    /// `None` uses the platform default (enabled on macOS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_remote_keep_awake: Option<bool>,
    /// Require external AC power before honoring remote activity.
    pub only_on_ac_power: bool,
    /// Local input must be idle for less than this many seconds. Range: 5..=3600.
    pub activity_idle_threshold_secs: u64,
    /// Minimum seconds between outbound pulses per peer. Range: 5..=300.
    pub pulse_interval_secs: u64,
}

impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            broadcast_activity: None,
            accept_remote_keep_awake: None,
            only_on_ac_power: true,
            activity_idle_threshold_secs: 60,
            pulse_interval_secs: 15,
        }
    }
}

impl PowerConfig {
    pub fn effective_broadcast_activity(&self, platform: &PlatformKind) -> bool {
        self.broadcast_activity
            .unwrap_or(matches!(platform, PlatformKind::Windows))
    }

    pub fn effective_accept_remote_keep_awake(&self, platform: &PlatformKind) -> bool {
        self.accept_remote_keep_awake
            .unwrap_or(matches!(platform, PlatformKind::Macos))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VfsMountConfig {
    /// Target device name, node ID, or other device selector.
    pub device: String,
    /// Windows drive letter, such as G:.
    pub drive: String,
    /// Optional volume label. Defaults to the device name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Enable automatic mounting on startup.
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VfsConfig {
    pub enabled: bool,
    /// Virtual root names and local paths, including ~/ paths. An empty map selects platform defaults.
    pub roots: BTreeMap<String, String>,
    /// Names hidden from default listings, search, recent files, and the virtual tree.
    pub exclude_names: Vec<String>,
    /// Move deleted items to the trash directory inside their exposed root.
    pub soft_delete: bool,
    pub trash_dir_name: String,
    pub mounts: Vec<VfsMountConfig>,
    /// How long online metadata snapshots can be reused, in milliseconds.
    pub metadata_cache_ttl_ms: u64,
    /// Size above which a mount can mark files offline to suppress thumbnail reads.
    pub offline_attr_threshold_bytes: u64,
    /// Maximum payload per read or write.
    pub max_read_chunk_bytes: usize,
}

impl Default for VfsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            roots: BTreeMap::new(),
            exclude_names: [
                ".DS_Store",
                "Thumbs.db",
                "desktop.ini",
                "node_modules",
                ".git",
                ".Trash",
                ".lanx_trash",
                "__pycache__",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            soft_delete: true,
            trash_dir_name: ".lanx_trash".to_string(),
            mounts: Vec::new(),
            metadata_cache_ttl_ms: 3000,
            offline_attr_threshold_bytes: 2 * 1024 * 1024,
            max_read_chunk_bytes: 1024 * 1024,
        }
    }
}

impl VfsConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if !(4096..=2_097_152).contains(&self.max_read_chunk_bytes) {
            errors.push("vfs.max_read_chunk_bytes must be between 4096 and 2097152".into());
        }
        let valid_name = |name: &str| {
            !name.trim().is_empty()
                && name != "."
                && !name.contains(['/', '\\', '\0'])
                && !name.contains("..")
        };
        if !valid_name(&self.trash_dir_name) {
            errors.push("vfs.trash_dir_name must be a single directory name".into());
        }
        for name in self.roots.keys() {
            if !valid_name(name) || name.eq_ignore_ascii_case(".lanx") {
                errors.push(format!("invalid vfs.roots name '{name}'"));
            }
        }
        let mut enabled_drives = std::collections::BTreeSet::new();
        for (idx, mount) in self.mounts.iter().enumerate() {
            if mount.device.trim().is_empty() {
                errors.push(format!("vfs.mounts[{idx}].device must not be empty"));
            }
            match mount.drive.as_bytes() {
                [letter, b':'] | [letter, b':', b'\\'] if letter.is_ascii_alphabetic() => {
                    if mount.enabled && !enabled_drives.insert(letter.to_ascii_uppercase()) {
                        errors.push(format!("duplicate enabled vfs drive '{}'", mount.drive));
                    }
                }
                _ => errors.push(format!("vfs.mounts[{idx}].drive must be a drive letter")),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub device_name: String,
    pub identity_file: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            device_name: default_device_name(),
            identity_file: "identity.key".to_string(),
        }
    }
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lanx-node".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub cluster_key: String,
    pub agent_exec_enabled: bool,
    pub local_api_require_token: bool,
    pub allow_non_loopback_api: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            cluster_key: DEFAULT_CLUSTER_KEY_PLACEHOLDER.to_string(),
            agent_exec_enabled: false,
            local_api_require_token: false,
            allow_non_loopback_api: false,
        }
    }
}

impl SecurityConfig {
    /// Templates can omit the key until an environment override or initialization supplies it.
    pub fn validate_runtime_key(&self) -> Result<(), ConfigError> {
        if matches!(
            self.cluster_key.trim(),
            "" | DEFAULT_CLUSTER_KEY_PLACEHOLDER
        ) {
            return Err(ConfigError::Validation(vec![
                "security.cluster_key is missing or uses the public placeholder. Run `lanx init` \
                 or set a unique 256-bit key in security.cluster_key or LANX_CLUSTER_KEY"
                    .into(),
            ]));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub listen_port: u16,
    pub local_api_addr: String,
    pub static_peers: Vec<String>,
    pub allow_interfaces: Vec<String>,
    pub deny_interfaces: Vec<String>,
    pub allow_overlay_subnets: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_MESH_PORT,
            local_api_addr: DEFAULT_LOCAL_API_ADDR.to_string(),
            static_peers: Vec::new(),
            allow_interfaces: Vec::new(),
            deny_interfaces: Vec::new(),
            allow_overlay_subnets: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConflictPolicy {
    Rename,
    Overwrite,
    Reject,
}

impl Default for ConflictPolicy {
    fn default() -> Self {
        Self::Rename
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferConfig {
    pub download_dir: String,
    pub conflict_policy: ConflictPolicy,
    pub chunk_size_bytes: usize,
    pub max_concurrent_transfers: usize,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            download_dir: "~/Downloads/Lanx".to_string(),
            conflict_policy: ConflictPolicy::Rename,
            chunk_size_bytes: 262_144,
            max_concurrent_transfers: 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClipboardConfig {
    pub auto_sync: bool,
    pub sync_images: bool,
    pub max_bytes: usize,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            auto_sync: true,
            sync_images: true,
            max_bytes: 33_554_432,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CurveMode {
    Linear,
    Power,
    Sigmoid,
}

impl Default for CurveMode {
    fn default() -> Self {
        Self::Power
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScreenRect {
    pub device: String,
    pub display_index: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Default for ScreenRect {
    fn default() -> Self {
        Self {
            device: "self".to_string(),
            display_index: 0,
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TopologyConfig {
    pub screens: Vec<ScreenRect>,
    /// Optional shorthand directional neighbors: `"left" | "right" | "top" | "bottom" -> device selector`.
    pub neighbors: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SensitivityProfile {
    pub mode: CurveMode,
    pub base_gain: f64,
    pub accel_factor: f64,
    pub accel_exponent: f64,
    pub speed_threshold: f64,
    pub max_multiplier: f64,
    pub scroll_gain_x: f64,
    pub scroll_gain_y: f64,
    pub invert_scroll_y: bool,
}

impl Default for SensitivityProfile {
    fn default() -> Self {
        Self {
            mode: CurveMode::Power,
            base_gain: 1.0,
            accel_factor: 0.08,
            accel_exponent: 1.2,
            speed_threshold: 1.5,
            max_multiplier: 3.0,
            scroll_gain_x: 1.0,
            scroll_gain_y: 1.0,
            invert_scroll_y: false,
        }
    }
}

impl SensitivityProfile {
    /// Applies a per-target partial override on top of this base sensitivity profile.
    pub fn with_override(&self, ov: &TargetSensitivityOverride) -> Self {
        Self {
            mode: ov.mode.unwrap_or(self.mode),
            base_gain: ov.base_gain.unwrap_or(self.base_gain),
            accel_factor: ov.accel_factor.unwrap_or(self.accel_factor),
            accel_exponent: ov.accel_exponent.unwrap_or(self.accel_exponent),
            speed_threshold: ov.speed_threshold.unwrap_or(self.speed_threshold),
            max_multiplier: ov.max_multiplier.unwrap_or(self.max_multiplier),
            scroll_gain_x: ov.scroll_gain_x.unwrap_or(self.scroll_gain_x),
            scroll_gain_y: ov.scroll_gain_y.unwrap_or(self.scroll_gain_y),
            invert_scroll_y: ov.invert_scroll_y.unwrap_or(self.invert_scroll_y),
        }
    }
}

/// Optional per-target sensitivity and hotkey profile overrides (keyed by device_name, NodeId, or platform).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetSensitivityOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<CurveMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_gain: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accel_factor: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accel_exponent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_threshold: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_multiplier: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scroll_gain_x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scroll_gain_y: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invert_scroll_y: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hotkey_profile: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyRuleConfig {
    pub id: String,
    pub target: String,
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KvmConfig {
    pub enabled: bool,
    pub panic_hotkey: String,
    pub edge_dwell_ms: u32,
    pub corner_deadzone_px: u32,
    pub udp_fastpath: bool,
    pub telemetry_redact_text_keys: bool,
    pub topology: TopologyConfig,
    pub sensitivity_default: SensitivityProfile,
    pub per_target_overrides: BTreeMap<String, TargetSensitivityOverride>,
    pub custom_hotkey_rules: Vec<HotkeyRuleConfig>,
}

impl Default for KvmConfig {
    fn default() -> Self {
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "macos".to_string(),
            TargetSensitivityOverride {
                mode: Some(CurveMode::Power),
                base_gain: Some(0.95),
                accel_factor: Some(0.12),
                invert_scroll_y: Some(true),
                hotkey_profile: Some("win_to_mac".to_string()),
                ..Default::default()
            },
        );
        overrides.insert(
            "android".to_string(),
            TargetSensitivityOverride {
                mode: Some(CurveMode::Linear),
                base_gain: Some(0.75),
                hotkey_profile: Some("desktop_to_android".to_string()),
                ..Default::default()
            },
        );

        Self {
            enabled: true,
            panic_hotkey: DEFAULT_PANIC_HOTKEY.to_string(),
            edge_dwell_ms: 35,
            corner_deadzone_px: 32,
            udp_fastpath: true,
            telemetry_redact_text_keys: true,
            topology: TopologyConfig::default(),
            sensitivity_default: SensitivityProfile::default(),
            per_target_overrides: overrides,
            custom_hotkey_rules: vec![HotkeyRuleConfig {
                id: "quick_android_back".to_string(),
                target: "android".to_string(),
                from: "Alt+Left".to_string(),
                to: "Consumer:AC_Back".to_string(),
            }],
        }
    }
}

/// Structured configuration error returned by `validate()` and `merge_patch()`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("patch document must be a JSON object")]
    PatchNotObject,
    #[error("serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),
    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("configuration validation failed: {}", .0.join("; "))]
    Validation(Vec<String>),
}

/// Result of applying an RFC 7396 JSON Merge Patch to `LanxConfig`.
#[derive(Clone, Debug)]
pub struct ConfigPatchOutcome {
    pub candidate: LanxConfig,
    pub changed_paths: Vec<String>,
    pub rekey_triggered: bool,
    pub rebind_required: bool,
}

impl LanxConfig {
    pub fn effective_peer_policy(&self, node_id: &str, device_name: &str) -> PeerPolicyConfig {
        self.peers
            .get(node_id)
            .or_else(|| {
                self.peers.iter().find_map(|(key, policy)| {
                    key.eq_ignore_ascii_case(device_name).then_some(policy)
                })
            })
            .cloned()
            .unwrap_or_default()
    }

    pub fn is_peer_disabled(&self, node_id: &str, device_name: &str) -> bool {
        !self.effective_peer_policy(node_id, device_name).enabled
    }

    /// Default settings with a fresh key for a new cluster.
    pub fn initialized() -> Self {
        let mut cfg = Self::default();
        cfg.security.cluster_key = Self::generate_cluster_key();
        cfg
    }

    /// Generates a fresh 256-bit high-entropy `cluster_key` (`lanx_k1_<43-char-base64url>`).
    pub fn generate_cluster_key() -> String {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        format!("lanx_k1_{encoded}")
    }

    /// Parses a `LanxConfig` from TOML and validates it.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serializes this `LanxConfig` to pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Returns a JSON representation of this config, optionally redacting `security.cluster_key`.
    pub fn to_json_value(&self, redact_secrets: bool) -> serde_json::Value {
        let mut val = serde_json::to_value(self).expect("LanxConfig is always JSON-serializable");
        if redact_secrets {
            if let Some(sec) = val.get_mut("security").and_then(|v| v.as_object_mut()) {
                sec.insert(
                    "cluster_key".to_string(),
                    serde_json::Value::String("<redacted>".to_string()),
                );
            }
        }
        val
    }

    /// Returns the effective `SensitivityProfile` and optional `hotkey_profile` for a given target.
    /// Precedence: exact `node_id` -> exact `device_name` (case-insensitive) -> `platform` -> default.
    pub fn resolve_target_profile(
        &self,
        node_id: &str,
        device_name: &str,
        platform: &str,
    ) -> (SensitivityProfile, Option<String>) {
        let lookup = |key: &str| {
            self.kvm
                .per_target_overrides
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v)
        };

        let ov = lookup(node_id)
            .or_else(|| lookup(device_name))
            .or_else(|| lookup(platform));

        match ov {
            Some(o) => (
                self.kvm.sensitivity_default.with_override(o),
                o.hotkey_profile.clone(),
            ),
            None => (self.kvm.sensitivity_default.clone(), None),
        }
    }

    /// Validates the config schema, including templates. Before starting a mesh,
    /// also call [`SecurityConfig::validate_runtime_key`] on the effective settings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors = Vec::new();
        self.vfs.validate(&mut errors);
        if self.audio.master_volume > 150 {
            errors.push("audio.master_volume must be between 0 and 150".into());
        }
        if !(10..=100).contains(&self.audio.target_buffer_ms) {
            errors.push("audio.target_buffer_ms must be between 10 and 100".into());
        }
        if self.audio.unfocused_duck_percent > 100 {
            errors.push("audio.unfocused_duck_percent must be between 0 and 100".into());
        }
        for (key, peer) in &self.peers {
            if peer.audio_volume > 150 {
                errors.push(format!(
                    "peers.{key}.audio_volume must be between 0 and 150"
                ));
            }
        }
        if !(5..=3600).contains(&self.power.activity_idle_threshold_secs) {
            errors.push("power.activity_idle_threshold_secs must be between 5 and 3600".into());
        }
        if !(5..=300).contains(&self.power.pulse_interval_secs) {
            errors.push("power.pulse_interval_secs must be between 5 and 300".into());
        }
        if self.power.pulse_interval_secs > self.power.activity_idle_threshold_secs {
            errors.push(
                "power.pulse_interval_secs must not exceed activity_idle_threshold_secs".into(),
            );
        }

        if self.node.device_name.trim().is_empty() {
            errors.push("node.device_name must not be empty".to_string());
        }
        if self.security.cluster_key.trim().is_empty() {
            errors.push("security.cluster_key must not be empty".to_string());
        }

        match self.network.local_api_addr.parse::<SocketAddr>() {
            Ok(addr) => {
                if !self.security.allow_non_loopback_api && !addr.ip().is_loopback() {
                    errors.push(format!(
                        "network.local_api_addr '{}' must be a loopback address unless security.allow_non_loopback_api = true",
                        self.network.local_api_addr
                    ));
                }
            }
            Err(e) => {
                errors.push(format!(
                    "network.local_api_addr '{}' is not a valid socket address: {e}",
                    self.network.local_api_addr
                ));
            }
        }

        for (field, list) in [
            ("network.allow_interfaces", &self.network.allow_interfaces),
            ("network.deny_interfaces", &self.network.deny_interfaces),
        ] {
            for entry in list {
                let trimmed = entry.trim();
                if trimmed.is_empty() {
                    errors.push(format!("{field} contains an empty entry"));
                } else if trimmed.contains('/') && !is_valid_ipv4_cidr(trimmed) {
                    errors.push(format!("{field} contains invalid IPv4 CIDR '{trimmed}'"));
                }
            }
        }

        if !(4096..=1_048_576).contains(&self.transfer.chunk_size_bytes) {
            errors.push(format!(
                "transfer.chunk_size_bytes ({}) must be between 4096 and 1048576",
                self.transfer.chunk_size_bytes
            ));
        }
        if self.transfer.max_concurrent_transfers == 0 {
            errors.push("transfer.max_concurrent_transfers must be >= 1".to_string());
        }
        if self.clipboard.max_bytes < 1024 {
            errors.push("clipboard.max_bytes must be >= 1024".to_string());
        }

        if let Err(e) = hid::parse_chord(&self.kvm.panic_hotkey) {
            errors.push(format!(
                "kvm.panic_hotkey '{}' is invalid: {e}",
                self.kvm.panic_hotkey
            ));
        }

        validate_sensitivity_profile("kvm.sensitivity_default", &self.kvm.sensitivity_default, &mut errors);

        for (target_key, ov) in &self.kvm.per_target_overrides {
            let prefix = format!("kvm.per_target_overrides.{target_key}");
            let merged = self.kvm.sensitivity_default.with_override(ov);
            validate_sensitivity_profile(&prefix, &merged, &mut errors);
        }

        for (idx, rule) in self.kvm.custom_hotkey_rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                errors.push(format!("kvm.custom_hotkey_rules[{idx}].id must not be empty"));
            }
            if let Err(e) = hid::parse_chord(&rule.from) {
                errors.push(format!(
                    "kvm.custom_hotkey_rules[{idx}].from '{}' is invalid: {e}",
                    rule.from
                ));
            }
            if let Err(e) = hid::parse_chord(&rule.to) {
                errors.push(format!(
                    "kvm.custom_hotkey_rules[{idx}].to '{}' is invalid: {e}",
                    rule.to
                ));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors))
        }
    }

    /// Applies an RFC 7396 JSON Merge Patch, validates the resulting config, and classifies changes.
    pub fn merge_patch(&self, patch: &serde_json::Value) -> Result<ConfigPatchOutcome, ConfigError> {
        if !patch.is_object() {
            return Err(ConfigError::PatchNotObject);
        }

        let before = serde_json::to_value(self)?;
        let mut merged = before.clone();
        apply_rfc7396_merge_patch(&mut merged, patch);

        // Security settings must be named fields, never a positional Serde struct.
        if merged
            .get("security")
            .is_some_and(|value| !value.is_object())
        {
            return Err(ConfigError::Validation(vec![
                "security must be a JSON object".into(),
            ]));
        }
        let candidate: LanxConfig = serde_json::from_value(merged)?;
        let rekey_triggered = self.security.cluster_key != candidate.security.cluster_key;
        if rekey_triggered {
            candidate.security.validate_runtime_key()?;
        }
        candidate.validate()?;

        let after = serde_json::to_value(&candidate)?;
        let mut changed_paths = Vec::new();
        collect_changed_paths("", &before, &after, &mut changed_paths);
        changed_paths.sort();

        let rebind_required = self.network.listen_port != candidate.network.listen_port
            || self.network.local_api_addr != candidate.network.local_api_addr;

        Ok(ConfigPatchOutcome {
            candidate,
            changed_paths,
            rekey_triggered,
            rebind_required,
        })
    }
}

fn validate_sensitivity_profile(prefix: &str, p: &SensitivityProfile, errors: &mut Vec<String>) {
    if !p.base_gain.is_finite() || p.base_gain <= 0.0 || p.base_gain > 20.0 {
        errors.push(format!(
            "{prefix}.base_gain ({}) must be in (0.0, 20.0]",
            p.base_gain
        ));
    }
    if !p.accel_factor.is_finite() || p.accel_factor < 0.0 || p.accel_factor > 10.0 {
        errors.push(format!(
            "{prefix}.accel_factor ({}) must be in [0.0, 10.0]",
            p.accel_factor
        ));
    }
    if !p.accel_exponent.is_finite() || p.accel_exponent <= 0.0 || p.accel_exponent > 10.0 {
        errors.push(format!(
            "{prefix}.accel_exponent ({}) must be in (0.0, 10.0]",
            p.accel_exponent
        ));
    }
    if !p.speed_threshold.is_finite() || p.speed_threshold < 0.0 {
        errors.push(format!(
            "{prefix}.speed_threshold ({}) must be >= 0.0",
            p.speed_threshold
        ));
    }
    if !p.max_multiplier.is_finite() || p.max_multiplier < 1.0 || p.max_multiplier > 20.0 {
        errors.push(format!(
            "{prefix}.max_multiplier ({}) must be in [1.0, 20.0]",
            p.max_multiplier
        ));
    }
    if !p.scroll_gain_x.is_finite() || p.scroll_gain_x <= 0.0 || p.scroll_gain_x > 20.0 {
        errors.push(format!(
            "{prefix}.scroll_gain_x ({}) must be in (0.0, 20.0]",
            p.scroll_gain_x
        ));
    }
    if !p.scroll_gain_y.is_finite() || p.scroll_gain_y <= 0.0 || p.scroll_gain_y > 20.0 {
        errors.push(format!(
            "{prefix}.scroll_gain_y ({}) must be in (0.0, 20.0]",
            p.scroll_gain_y
        ));
    }
}

/// Validates an IPv4 CIDR string like `"192.168.1.0/24"`.
pub fn is_valid_ipv4_cidr(s: &str) -> bool {
    let Some((ip_str, prefix_str)) = s.split_once('/') else {
        return false;
    };
    if ip_str.parse::<Ipv4Addr>().is_err() {
        return false;
    }
    match prefix_str.parse::<u8>() {
        Ok(p) => p <= 32,
        Err(_) => false,
    }
}

/// RFC 7396 JSON Merge Patch algorithm.
pub fn apply_rfc7396_merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    if let serde_json::Value::Object(patch_map) = patch {
        if !target.is_object() {
            *target = serde_json::Value::Object(serde_json::Map::new());
        }
        let target_map = target.as_object_mut().expect("target is object");
        for (k, v) in patch_map {
            if v.is_null() {
                target_map.remove(k);
            } else {
                let entry = target_map
                    .entry(k.clone())
                    .or_insert(serde_json::Value::Null);
                apply_rfc7396_merge_patch(entry, v);
            }
        }
    } else {
        *target = patch.clone();
    }
}

fn collect_changed_paths(
    prefix: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
    out: &mut Vec<String>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (serde_json::Value::Object(bm), serde_json::Value::Object(am)) => {
            for (k, av) in am {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match bm.get(k) {
                    Some(bv) => collect_changed_paths(&path, bv, av, out),
                    None => out.push(path),
                }
            }
            for k in bm.keys() {
                if !am.contains_key(k) {
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    out.push(path);
                }
            }
        }
        _ => {
            if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
        }
    }
}

#[cfg(test)]
mod peer_policy_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn audio_defaults_and_patch_bounds() {
        let cfg = LanxConfig::from_toml_str("[peers.old]\nenabled = true").unwrap();
        assert_eq!(cfg.audio, AudioConfig::default());
        assert_eq!(cfg.peers["old"], PeerPolicyConfig::default());
        assert!(!cfg.peers["old"].audio_enabled);
        assert!(cfg.peers["old"].audio_mute_remote_on_disconnect);
        assert!(cfg.effective_peer_policy("new", "new").audio_mute_remote_on_disconnect);
        for bad in [
            json!({"audio":{"master_volume":151}}),
            json!({"audio":{"target_buffer_ms":9}}),
            json!({"audio":{"target_buffer_ms":101}}),
            json!({"audio":{"unfocused_duck_percent":101}}),
            json!({"peers":{"old":{"audio_volume":151}}}),
        ] {
            assert!(cfg.merge_patch(&bad).is_err());
        }
        let cfg = cfg
            .merge_patch(&json!({
                "audio":{"master_volume":150, "target_buffer_ms":10},
                "peers":{"old":{"audio_volume":0, "audio_mute_remote_on_disconnect":false}}
            }))
            .unwrap()
            .candidate;
        assert!(!cfg.peers["old"].audio_mute_remote_on_disconnect);
        assert_eq!(
            LanxConfig::from_toml_str(&cfg.to_toml_string().unwrap()).unwrap(),
            cfg
        );
    }

    #[test]
    fn legacy_config_round_trips_without_a_peers_table() {
        let legacy = r#"
[node]
device_name = "Legacy peer"
[kvm.topology.neighbors]
bottom = "Tablet"
"#;
        let config = LanxConfig::from_toml_str(legacy).unwrap();
        assert!(config.peers.is_empty());
        assert_eq!(
            config.effective_peer_policy("n-legacy", "Tablet"),
            PeerPolicyConfig::default()
        );
        let round_trip = config.to_toml_string().unwrap();
        assert!(!round_trip.contains("[peers"));
        assert_eq!(LanxConfig::from_toml_str(&round_trip).unwrap(), config);
    }

    #[test]
    fn nested_map_merge_preserves_siblings_and_null_removes_keys() {
        let config = LanxConfig::default()
            .merge_patch(&json!({
                "peers": {
                    "n-tablet": { "enabled": false, "clipboard_enabled": false },
                    "Desk": { "keep_awake_enabled": false }
                },
                "kvm": { "topology": { "neighbors": { "left": "Desk", "bottom": "Tablet" } } }
            }))
            .unwrap()
            .candidate;
        let updated = config
            .merge_patch(&json!({
                "kvm": {
                    "per_target_overrides": { "macos": { "base_gain": 1.35 } },
                    "topology": { "neighbors": { "bottom": null } }
                },
                "peers": { "n-tablet": { "kvm_enabled": false }, "Desk": null }
            }))
            .unwrap()
            .candidate;
        let before = &config.kvm.per_target_overrides["macos"];
        let after = &updated.kvm.per_target_overrides["macos"];
        assert_eq!(after.base_gain, Some(1.35));
        assert_eq!(after.invert_scroll_y, Some(true));
        assert_eq!(after.hotkey_profile, before.hotkey_profile);
        assert_eq!(
            updated.kvm.topology.neighbors,
            BTreeMap::from([("left".into(), "Desk".into())])
        );
        assert!(!updated.peers.contains_key("Desk"));
        assert_eq!(
            updated.peers["n-tablet"],
            PeerPolicyConfig {
                enabled: false,
                kvm_enabled: false,
                clipboard_enabled: false,
                keep_awake_enabled: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn exact_id_takes_precedence_over_case_insensitive_device_name() {
        let cfg = LanxConfig::from_toml_str(
            "[peers.Tablet]\nenabled = false\n[peers.n-tablet]\nkvm_enabled = false\n",
        )
        .unwrap();
        assert!(cfg.is_peer_disabled("n-other", "tABLeT"));
        assert!(!cfg.is_peer_disabled("n-tablet", "tablet"));
        assert!(!cfg.effective_peer_policy("n-tablet", "tablet").kvm_enabled);
        assert_eq!(
            cfg.effective_peer_policy("n-unknown", "unknown"),
            PeerPolicyConfig::default()
        );
    }
}

#[cfg(test)]
mod power_tests {
    use super::*;

    #[test]
    fn power_config_defaults_and_legacy_toml_roundtrip() {
        let legacy = LanxConfig::from_toml_str("[node]\ndevice_name = 'legacy'\n").unwrap();
        assert_eq!(legacy.node.device_name, "legacy");
        assert_eq!(legacy.power, PowerConfig::default());
        assert_eq!(legacy.power.broadcast_activity, None);
        assert_eq!(legacy.power.accept_remote_keep_awake, None);
        assert!(legacy.power.only_on_ac_power);
        assert_eq!(legacy.power.activity_idle_threshold_secs, 60);
        assert_eq!(legacy.power.pulse_interval_secs, 15);
        let serialized = legacy.to_toml_string().unwrap();
        assert!(!serialized.contains("broadcast_activity"));
        assert!(!serialized.contains("accept_remote_keep_awake"));
        assert_eq!(LanxConfig::from_toml_str(&serialized).unwrap(), legacy);
    }

    #[test]
    fn power_config_resolves_platform_defaults_and_overrides() {
        let defaults = PowerConfig::default();
        let overrides = LanxConfig::from_toml_str(
            "[power]\nbroadcast_activity = false\naccept_remote_keep_awake = true\nonly_on_ac_power = false",
        )
        .unwrap();
        for (platform, broadcasts, accepts) in [
            (PlatformKind::Windows, true, false),
            (PlatformKind::Macos, false, true),
            (PlatformKind::Android, false, false),
            (PlatformKind::Linux, false, false),
        ] {
            assert_eq!(defaults.effective_broadcast_activity(&platform), broadcasts);
            assert_eq!(defaults.effective_accept_remote_keep_awake(&platform), accepts);
            assert!(!overrides.power.effective_broadcast_activity(&platform));
            assert!(overrides.power.effective_accept_remote_keep_awake(&platform));
        }
        assert!(!overrides.power.only_on_ac_power);
        assert_eq!(
            LanxConfig::from_toml_str(&overrides.to_toml_string().unwrap()).unwrap(),
            overrides
        );
    }

    #[test]
    fn power_config_validates_intervals() {
        let mut cfg = LanxConfig::default();
        for (threshold, interval, valid) in [
            (4, 5, false),
            (5, 5, true),
            (3600, 300, true),
            (3601, 300, false),
            (60, 4, false),
            (3600, 301, false),
            (60, 61, false),
        ] {
            cfg.power.activity_idle_threshold_secs = threshold;
            cfg.power.pulse_interval_secs = interval;
            assert_eq!(cfg.validate().is_ok(), valid, "{threshold}, {interval}");
        }
    }
}

#[cfg(test)]
mod vfs_tests {
    use super::*;

    #[test]
    fn vfs_config_defaults_and_old_toml() {
        let old = LanxConfig::from_toml_str("[node]\ndevice_name = 'legacy'\n").unwrap();
        assert_eq!(old.vfs, VfsConfig::default());
        assert!(old.vfs.enabled && old.vfs.soft_delete);
        assert_eq!(old.vfs.exclude_names.len(), 8);
        assert_eq!(old.vfs.metadata_cache_ttl_ms, 3000);
        assert_eq!(old.vfs.offline_attr_threshold_bytes, 2_097_152);
        assert_eq!(old.vfs.max_read_chunk_bytes, 1_048_576);
        let new = LanxConfig::from_toml_str(
            "[vfs]\nsoft_delete = false\n[vfs.roots]\nDocs = '~/Documents'\n\
             [[vfs.mounts]]\ndevice = 'test-mac'\ndrive = 'G:\\'\nenabled = true\n",
        )
        .unwrap();
        assert!(!new.vfs.soft_delete);
        assert_eq!(new.vfs.trash_dir_name, ".lanx_trash");
        assert_eq!(new.vfs.roots["Docs"], "~/Documents");
        assert_eq!(new.vfs.mounts[0].drive, "G:\\");
        assert_eq!(
            new,
            LanxConfig::from_toml_str(&new.to_toml_string().unwrap()).unwrap()
        );
    }

    #[test]
    fn vfs_config_validates_chunk_roots_trash_and_mounts() {
        let mut cfg = LanxConfig::default();
        for (size, valid) in [
            (4095, false),
            (4096, true),
            (2_097_152, true),
            (2_097_153, false),
        ] {
            cfg.vfs.max_read_chunk_bytes = size;
            assert_eq!(cfg.validate().is_ok(), valid, "{size}");
        }
        cfg.vfs.max_read_chunk_bytes = 4096;
        for name in ["", ".", "bad..name", "a/b", "a\\b"] {
            cfg.vfs.trash_dir_name = name.to_owned();
            assert!(cfg.validate().is_err(), "{name}");
        }
        cfg.vfs.trash_dir_name = "trash".into();
        for name in ["", ".", ".lanx", "bad..name", "a/b", "a\\b"] {
            cfg.vfs.roots.insert(name.into(), "/tmp".into());
            assert!(cfg.validate().is_err(), "{name}");
            cfg.vfs.roots.clear();
        }
        let mut mount = VfsMountConfig {
            device: "test-mac".into(),
            drive: "G:".into(),
            enabled: true,
            label: None,
        };
        cfg.vfs.mounts.push(mount.clone());
        mount.drive = "g:\\".into();
        cfg.vfs.mounts.push(mount);
        assert!(cfg.validate().is_err());
        cfg.vfs.mounts[1].enabled = false;
        assert!(cfg.validate().is_ok());
        for drive in ["G", "1:", "é:", "G:/", "G:\\more"] {
            cfg.vfs.mounts[1].drive = drive.into();
            assert!(cfg.validate().is_err(), "{drive}");
        }
        cfg.vfs.mounts[1].drive = "H:".into();
        cfg.vfs.mounts[1].device.clear();
        assert!(cfg.validate().is_err());
    }
}
