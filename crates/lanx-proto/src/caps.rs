use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Well-known `lanx` capability names negotiated during handshake.
///
/// Code must always feature-gate via `NegotiatedCaps` and NEVER branch on `app_version`.
pub mod cap {
    pub const AUDIO_STREAM: &str = "audio.stream";
    pub const VFS_ACCESS: &str = "vfs.access";
    pub const CORE_PING: &str = "core.ping";
    pub const DEVICE_INFO: &str = "device.info";
    pub const POWER_KEEP_AWAKE: &str = "power.keep_awake";
    pub const FILE_STREAM: &str = "file.stream";
    pub const CLIPBOARD_TEXT: &str = "clipboard.text";
    pub const CLIPBOARD_IMAGE: &str = "clipboard.image";
    pub const AGENT_CONFIG: &str = "agent.config";
    pub const AGENT_EXEC: &str = "agent.exec";
    pub const AGENT_SCREENSHOT: &str = "agent.screenshot";
    pub const AGENT_INJECT: &str = "agent.inject";
    pub const KVM_INPUT: &str = "kvm.input";
    pub const KVM_TELEMETRY: &str = "kvm.telemetry";
}

/// Advertised capability with version range and optional extensible parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Capability {
    pub name: String,
    pub min_ver: u16,
    pub max_ver: u16,
    #[serde(default)]
    pub params: BTreeMap<String, serde_json::Value>,
}

impl Capability {
    pub fn audio_stream(capture: bool, playback: bool) -> Self {
        Self::v1(cap::AUDIO_STREAM)
            .with_param("capture", capture.into())
            .with_param("playback", playback.into())
    }

    pub fn new(name: impl Into<String>, min_ver: u16, max_ver: u16) -> Self {
        Self {
            name: name.into(),
            min_ver,
            max_ver,
            params: BTreeMap::new(),
        }
    }

    pub fn v1(name: impl Into<String>) -> Self {
        Self::new(name, 1, 1)
    }

    pub fn with_param(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.params.insert(key.into(), value);
        self
    }
}

/// Ordered set of capabilities advertised by a node.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CapabilitySet {
    #[serde(default)]
    entries: BTreeMap<String, Capability>,
}

impl CapabilitySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_vec(caps: Vec<Capability>) -> Self {
        let mut set = Self::new();
        for c in caps {
            set.insert(c);
        }
        set
    }

    /// Standard Phase 1 local capability set.
    pub fn phase1_defaults(agent_exec_enabled: bool, kvm_enabled: bool) -> Self {
        let mut caps = vec![
            Capability::v1(cap::CORE_PING),
            Capability::v1(cap::DEVICE_INFO),
            Capability::v1(cap::POWER_KEEP_AWAKE),
            Capability::v1(cap::FILE_STREAM),
            Capability::v1(cap::VFS_ACCESS),
            Capability::v1(cap::CLIPBOARD_TEXT),
            Capability::v1(cap::CLIPBOARD_IMAGE),
            Capability::v1(cap::AGENT_CONFIG),
            Capability::v1(cap::AGENT_SCREENSHOT),
            Capability::v1(cap::AGENT_INJECT),
        ];
        if agent_exec_enabled {
            caps.push(Capability::v1(cap::AGENT_EXEC));
        }
        if kvm_enabled {
            caps.push(Capability::v1(cap::KVM_INPUT));
            caps.push(Capability::v1(cap::KVM_TELEMETRY));
        }
        Self::from_vec(caps)
    }

    pub fn insert(&mut self, cap: Capability) {
        self.entries.insert(cap.name.clone(), cap);
    }

    pub fn remove(&mut self, name: &str) -> Option<Capability> {
        self.entries.remove(name)
    }

    pub fn get(&self, name: &str) -> Option<&Capability> {
        self.entries.get(name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn to_vec(&self) -> Vec<Capability> {
        self.entries.values().cloned().collect()
    }

    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Truncated 8-byte BLAKE3 digest for compact inclusion in UDP `BeaconClaims`.
    pub fn digest(&self) -> [u8; 8] {
        let mut hasher = blake3::Hasher::new();
        for cap in self.entries.values() {
            hasher.update(cap.name.as_bytes());
            hasher.update(&cap.min_ver.to_be_bytes());
            hasher.update(&cap.max_ver.to_be_bytes());
            hasher.update(&[0]);
        }
        let hash = hasher.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(&hash.as_bytes()[..8]);
        out
    }

    /// Computes forward/backward-compatible capability intersection with a remote peer.
    pub fn intersect(&self, remote: &CapabilitySet) -> NegotiatedCaps {
        NegotiatedCaps::intersect_slices(&self.to_vec(), &remote.to_vec())
    }
}

impl From<Vec<Capability>> for CapabilitySet {
    fn from(value: Vec<Capability>) -> Self {
        Self::from_vec(value)
    }
}

/// Active negotiated capability entry for a peer session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NegotiatedCap {
    pub name: String,
    pub active_ver: u16,
    #[serde(default)]
    pub local_params: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub remote_params: BTreeMap<String, serde_json::Value>,
}

/// Intersection of local and remote capability sets (`active_caps = local ∩ remote`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NegotiatedCaps {
    #[serde(default)]
    active: BTreeMap<String, NegotiatedCap>,
}

impl NegotiatedCaps {
    /// Computes the negotiated capability intersection per `PROTOCOL.md §4.1`:
    /// for each capability present on both peers where
    /// `max(a.min_ver, b.min_ver) <= min(a.max_ver, b.max_ver)`,
    /// `active_ver = min(a.max_ver, b.max_ver)`.
    pub fn intersect_slices(local: &[Capability], remote: &[Capability]) -> Self {
        let remote_map: BTreeMap<&str, &Capability> =
            remote.iter().map(|c| (c.name.as_str(), c)).collect();
        let mut active = BTreeMap::new();

        for l in local {
            if l.min_ver > l.max_ver {
                continue;
            }
            if let Some(r) = remote_map.get(l.name.as_str()) {
                if r.min_ver > r.max_ver {
                    continue;
                }
                let lo = l.min_ver.max(r.min_ver);
                let hi = l.max_ver.min(r.max_ver);
                if lo <= hi {
                    active.insert(
                        l.name.clone(),
                        NegotiatedCap {
                            name: l.name.clone(),
                            active_ver: hi,
                            local_params: l.params.clone(),
                            remote_params: r.params.clone(),
                        },
                    );
                }
            }
        }

        Self { active }
    }

    pub fn supports(&self, name: &str) -> bool {
        self.active.contains_key(name)
    }

    pub fn active_version(&self, name: &str) -> Option<u16> {
        self.active.get(name).map(|c| c.active_ver)
    }

    pub fn get(&self, name: &str) -> Option<&NegotiatedCap> {
        self.active.get(name)
    }

    pub fn names(&self) -> Vec<String> {
        self.active.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.active.len()
    }

    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &NegotiatedCap)> {
        self.active.iter().map(|(k, v)| (k.as_str(), v))
    }
}
