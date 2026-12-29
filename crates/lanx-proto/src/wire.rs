use std::net::Ipv4Addr;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::caps::Capability;
use crate::id::{NodeId, PlatformKind};

/// 4-byte protocol magic `"LX01"` (`0x4C583031`).
pub const WIRE_MAGIC: [u8; 4] = *b"LX01";
/// Wire framing version 1.
pub const WIRE_VERSION_1: u16 = 1;
/// Default mesh TCP & UDP port (`LANX` keypad mnemonic `52690`).
pub const DEFAULT_MESH_PORT: u16 = 52690;
/// Default local Agent & Web UI HTTP/WS/MCP port (`127.0.0.1:52691`).
pub const DEFAULT_API_PORT: u16 = 52691;
/// Dedicated IPv4 LAN multicast discovery group.
pub const DISCOVERY_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 82, 88);

/// Maximum plaintext frame payload length on `Role::Control` (4 MiB).
pub const MAX_CONTROL_FRAME_LEN: usize = 4 * 1024 * 1024;
/// Maximum plaintext frame payload length on `Role::Bulk` (1 MiB).
pub const MAX_BULK_FRAME_LEN: usize = 1024 * 1024;

/// TCP stream preamble role byte: Control plane (`TCP_NODELAY`).
pub const STREAM_ROLE_CONTROL: u8 = 0x01;
/// TCP stream preamble role byte: Ticketed Bulk file transfer plane.
pub const STREAM_ROLE_BULK: u8 = 0x02;

/// `Envelope.flags`: expects response with `reply_to = Some(msg_id)`.
pub const FLAG_REQUEST: u32 = 1 << 0;
/// `Envelope.flags`: payload encodes an `RpcError`.
pub const FLAG_ERROR: u32 = 1 << 1;
/// `Envelope.flags`: payload contains concatenated raw binary `KvmFrame`(s) (TCP fallback).
pub const FLAG_KVM_BIN: u32 = 1 << 2;

/// `KvmFrame.kvm_flags`: target should reply with `KvmOp::TelemetryAck`.
pub const KVM_FLAG_WANT_TELEMETRY_ACK: u8 = 0x01;
/// `KvmFrame.kvm_flags`: event originated from synthetic `inject_input`.
pub const KVM_FLAG_SYNTHETIC_AGENT_INJECT: u8 = 0x02;
/// `KvmFrame.kvm_flags`: periodic Wi-Fi keep-awake pulse that must not refresh peer activity.
pub const KVM_FLAG_KEEP_AWAKE: u8 = 0x04;

/// Fixed 12-byte big-endian `KvmFrame` header size.
pub const KVM_FRAME_HEADER_LEN: usize = 12;

/// Well-known Control-plane `Envelope.msg_type` constants (`PROTOCOL.md §4.3`).
pub mod msg_type {
    pub const AUDIO_CONTROL: &str = "audio.control";
    pub const VFS_STAT: &str = "vfs.stat";
    pub const VFS_LIST: &str = "vfs.list";
    pub const VFS_READ: &str = "vfs.read";
    pub const VFS_WRITE: &str = "vfs.write";
    pub const VFS_TRUNCATE: &str = "vfs.truncate";
    pub const VFS_MKDIR: &str = "vfs.mkdir";
    pub const VFS_RENAME: &str = "vfs.rename";
    pub const VFS_DELETE: &str = "vfs.delete";
    pub const VFS_SEARCH: &str = "vfs.search";
    pub const VFS_RECENT: &str = "vfs.recent";
    pub const VFS_DISK_USAGE: &str = "vfs.disk_usage";

    pub const SYS_PING: &str = "sys.ping";
    pub const SYS_PONG: &str = "sys.pong";
    pub const SYS_CAPS_UPDATE: &str = "sys.caps_update";
    pub const SYS_UNSUPPORTED: &str = "sys.unsupported";

    pub const DEVICE_GET_INFO: &str = "device.get_info";
    pub const DEVICE_INFO: &str = "device.info";

    pub const POWER_KEEP_AWAKE: &str = "power.keep_awake";

    pub const FILE_OFFER: &str = "file.offer";
    pub const FILE_ACCEPT: &str = "file.accept";
    pub const FILE_COMPLETE: &str = "file.complete";
    pub const FILE_CANCEL: &str = "file.cancel";
    pub const FILE_RELAY_SEND: &str = "file.relay_send";

    pub const CLIP_GET: &str = "clip.get";
    pub const CLIP_SET: &str = "clip.set";
    pub const CLIP_PUSH: &str = "clip.push";

    pub const AGENT_GET_CONFIG: &str = "agent.get_config";
    pub const AGENT_PATCH_CONFIG: &str = "agent.patch_config";
    pub const AGENT_EXEC: &str = "agent.exec";
    pub const AGENT_SCREENSHOT: &str = "agent.screenshot";
    pub const AGENT_INJECT: &str = "agent.inject";
    pub const AGENT_TAIL_TELEMETRY: &str = "agent.tail_telemetry";
}

/// Structured machine-readable RPC & gateway error codes.
pub mod error_code {
    pub const FILE_NOT_FOUND: &str = "FILE_NOT_FOUND";
    pub const ALREADY_EXISTS: &str = "ALREADY_EXISTS";
    pub const NOT_A_DIRECTORY: &str = "NOT_A_DIRECTORY";
    pub const IS_A_DIRECTORY: &str = "IS_A_DIRECTORY";
    pub const DIR_NOT_EMPTY: &str = "DIR_NOT_EMPTY";
    pub const READ_ONLY: &str = "READ_ONLY";

    pub const UNSUPPORTED_MSG: &str = "UNSUPPORTED_MSG";
    pub const AMBIGUOUS_DEVICE: &str = "AMBIGUOUS_DEVICE";
    pub const DEVICE_NOT_FOUND: &str = "DEVICE_NOT_FOUND";
    pub const CAPABILITY_UNSUPPORTED: &str = "CAPABILITY_UNSUPPORTED";
    pub const EXEC_DISABLED: &str = "EXEC_DISABLED";
    pub const INVALID_CONFIG: &str = "INVALID_CONFIG";
    pub const INVALID_PATH: &str = "INVALID_PATH";
    pub const HASH_MISMATCH: &str = "HASH_MISMATCH";
    pub const TRANSFER_FAILED: &str = "TRANSFER_FAILED";
    pub const TIMEOUT: &str = "TIMEOUT";
    pub const PERMISSION_DENIED: &str = "PERMISSION_DENIED";
    pub const INVALID_REQUEST: &str = "INVALID_REQUEST";
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
}

/// Wire encoding/decoding errors.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("invalid audio frame: {0}")]
    InvalidAudio(&'static str),
    #[error("invalid protocol magic")]
    InvalidMagic,
    #[error("unexpected EOF / truncated frame: need {needed} bytes, got {got}")]
    Truncated { needed: usize, got: usize },
    #[error("unknown UDP packet kind: 0x{0:02x}")]
    UnknownUdpKind(u8),
    #[error("unknown TCP stream role: 0x{0:02x}")]
    UnknownStreamRole(u8),
    #[error("unknown bulk record tag: 0x{0:02x}")]
    UnknownBulkTag(u8),
    #[error("invalid UTF-8 in binary record: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    #[error("MessagePack encode error: {0}")]
    MsgPackEncode(#[from] rmp_serde::encode::Error),
    #[error("MessagePack decode error: {0}")]
    MsgPackDecode(#[from] rmp_serde::decode::Error),
}

/// UDP port `52690` packet kind discriminator (`PROTOCOL.md §2.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum UdpPktKind {
    DiscoveryBeacon = 0x01,
    DiscoveryAck = 0x02,
    FastPathKvm = 0x10,
    FastPathProbe = 0x11,
    FastPathProbeAck = 0x12,
    FastPathAudio = 0x20,
}

impl TryFrom<u8> for UdpPktKind {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::DiscoveryBeacon),
            0x02 => Ok(Self::DiscoveryAck),
            0x10 => Ok(Self::FastPathKvm),
            0x11 => Ok(Self::FastPathProbe),
            0x12 => Ok(Self::FastPathProbeAck),
            0x20 => Ok(Self::FastPathAudio),
            other => Err(WireError::UnknownUdpKind(other)),
        }
    }
}

/// 6-byte cleartext UDP header (authenticated as AAD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub kind: UdpPktKind,
    pub flags: u8,
}

impl UdpHeader {
    pub const LEN: usize = 6;

    pub fn encode(self) -> [u8; 6] {
        [
            WIRE_MAGIC[0],
            WIRE_MAGIC[1],
            WIRE_MAGIC[2],
            WIRE_MAGIC[3],
            self.kind as u8,
            self.flags,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < Self::LEN {
            return Err(WireError::Truncated {
                needed: Self::LEN,
                got: bytes.len(),
            });
        }
        if bytes[..4] != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let kind = UdpPktKind::try_from(bytes[4])?;
        Ok(Self {
            kind,
            flags: bytes[5],
        })
    }
}

/// TCP stream role byte in the 8-byte preamble (`PROTOCOL.md §3.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TcpStreamRole {
    Control = STREAM_ROLE_CONTROL,
    Bulk = STREAM_ROLE_BULK,
}

impl TryFrom<u8> for TcpStreamRole {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            STREAM_ROLE_CONTROL => Ok(Self::Control),
            STREAM_ROLE_BULK => Ok(Self::Bulk),
            other => Err(WireError::UnknownStreamRole(other)),
        }
    }
}

/// 8-byte TCP connection preamble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpPreamble {
    pub wire_version: u16,
    pub stream_role: TcpStreamRole,
    pub reserved: u8,
}

impl TcpPreamble {
    pub const LEN: usize = 8;

    pub fn new(stream_role: TcpStreamRole) -> Self {
        Self {
            wire_version: WIRE_VERSION_1,
            stream_role,
            reserved: 0,
        }
    }

    pub fn encode(self) -> [u8; 8] {
        let ver = self.wire_version.to_be_bytes();
        [
            WIRE_MAGIC[0],
            WIRE_MAGIC[1],
            WIRE_MAGIC[2],
            WIRE_MAGIC[3],
            ver[0],
            ver[1],
            self.stream_role as u8,
            self.reserved,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < Self::LEN {
            return Err(WireError::Truncated {
                needed: Self::LEN,
                got: bytes.len(),
            });
        }
        if bytes[..4] != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let wire_version = u16::from_be_bytes([bytes[4], bytes[5]]);
        let stream_role = TcpStreamRole::try_from(bytes[6])?;
        Ok(Self {
            wire_version,
            stream_role,
            reserved: bytes[7],
        })
    }
}

/// Plaintext payload of encrypted UDP discovery beacons (`0x01`) and acks (`0x02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconClaims {
    #[serde(default)]
    pub wire_versions: Vec<u16>,
    pub node_id: NodeId,
    #[serde(with = "serde_bytes")]
    pub instance_id: Vec<u8>,
    #[serde(default)]
    pub beacon_seq: u64,
    pub tcp_port: u16,
    pub device_name: String,
    #[serde(default)]
    pub platform: PlatformKind,
    #[serde(default, with = "serde_bytes")]
    pub cap_digest: Vec<u8>,
}

impl BeaconClaims {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        Ok(rmp_serde::to_vec_named(self)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Ok(rmp_serde::from_slice(bytes)?)
    }
}

/// Cleartext `ClientHello` initiating a `Role::Control` handshake (`PROTOCOL.md §3.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub supported_wire_versions: Vec<u16>,
    #[serde(with = "serde_bytes")]
    pub client_epk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub client_nonce: Vec<u8>,
}

/// Cleartext `ServerHello` completing ECDHE key exchange (`PROTOCOL.md §3.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub selected_wire_version: u16,
    #[serde(with = "serde_bytes")]
    pub server_epk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub server_nonce: Vec<u8>,
}

/// Encrypted mutual-auth payload exchanged in `ServerAuth` & `ClientAuth` (`PROTOCOL.md §3.2`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerHandshakePayload {
    #[serde(with = "serde_bytes")]
    pub session_id: Vec<u8>,
    pub node_id: NodeId,
    #[serde(with = "serde_bytes")]
    pub ed25519_pubkey: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub transcript_sig: Vec<u8>,
    pub device_name: String,
    #[serde(default)]
    pub platform: PlatformKind,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub udp_port: u16,
    #[serde(default)]
    pub receiver_udp_slot: u32,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

/// Cleartext attachment message sent on a fresh `Role::Bulk` TCP connection (`PROTOCOL.md §3.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkAttach {
    #[serde(with = "serde_bytes")]
    pub session_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub bulk_ticket: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sender_nonce: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub proof: Vec<u8>,
}

/// Responder reply to `BulkAttach` (`PROTOCOL.md §3.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkAccept {
    #[serde(with = "serde_bytes")]
    pub responder_nonce: Vec<u8>,
    pub ok: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Structured error payload returned inside error envelopes (`FLAG_ERROR`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

/// Extensible named-field MessagePack control envelope (`PROTOCOL.md §4.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub msg_type: String,
    pub msg_id: u64,
    #[serde(default)]
    pub reply_to: Option<u64>,
    #[serde(default)]
    pub flags: u32,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

impl Envelope {
    /// Serializes using named MessagePack map keys (never positional arrays) for forward compatibility.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        Ok(rmp_serde::to_vec_named(self)?)
    }

    /// Decodes from named MessagePack bytes (unknown extra keys are ignored cleanly).
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Ok(rmp_serde::from_slice(bytes)?)
    }

    pub fn request<T: Serialize>(
        msg_type: impl Into<String>,
        msg_id: u64,
        body: &T,
    ) -> Result<Self, WireError> {
        Ok(Self {
            msg_type: msg_type.into(),
            msg_id,
            reply_to: None,
            flags: FLAG_REQUEST,
            payload: rmp_serde::to_vec_named(body)?,
        })
    }

    pub fn response<T: Serialize>(
        msg_type: impl Into<String>,
        msg_id: u64,
        reply_to: u64,
        body: &T,
    ) -> Result<Self, WireError> {
        Ok(Self {
            msg_type: msg_type.into(),
            msg_id,
            reply_to: Some(reply_to),
            flags: 0,
            payload: rmp_serde::to_vec_named(body)?,
        })
    }

    pub fn notify<T: Serialize>(
        msg_type: impl Into<String>,
        msg_id: u64,
        body: &T,
    ) -> Result<Self, WireError> {
        Ok(Self {
            msg_type: msg_type.into(),
            msg_id,
            reply_to: None,
            flags: 0,
            payload: rmp_serde::to_vec_named(body)?,
        })
    }

    pub fn error(
        msg_type: impl Into<String>,
        msg_id: u64,
        reply_to: Option<u64>,
        err: &RpcError,
    ) -> Result<Self, WireError> {
        Ok(Self {
            msg_type: msg_type.into(),
            msg_id,
            reply_to,
            flags: FLAG_ERROR,
            payload: rmp_serde::to_vec_named(err)?,
        })
    }

    pub fn kvm_bin(msg_id: u64, encoded_kvm_frames: Vec<u8>) -> Self {
        Self {
            msg_type: "kvm.bin".to_string(),
            msg_id,
            reply_to: None,
            flags: FLAG_KVM_BIN,
            payload: encoded_kvm_frames,
        }
    }

    pub fn decode_payload<T: DeserializeOwned>(&self) -> Result<T, WireError> {
        Ok(rmp_serde::from_slice(&self.payload)?)
    }

    pub fn is_request(&self) -> bool {
        (self.flags & FLAG_REQUEST) != 0
    }

    pub fn is_error(&self) -> bool {
        (self.flags & FLAG_ERROR) != 0
    }

    pub fn is_kvm_bin(&self) -> bool {
        (self.flags & FLAG_KVM_BIN) != 0
    }
}

/// Bulk TCP inner binary frame records (`PROTOCOL.md §5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BulkRecord {
    /// `0x01`: `file_idx(u32 BE) || offset(u64 BE) || data`
    FileChunk {
        file_idx: u32,
        offset: u64,
        data: Vec<u8>,
    },
    /// `0x02`: `file_idx(u32 BE) || total_bytes(u64 BE) || blake3_digest([u8; 32])`
    FileEnd {
        file_idx: u32,
        total_bytes: u64,
        blake3_digest: [u8; 32],
    },
    /// `0x03`: `file_idx(u32 BE) || status(u8: 0=Ok,1=HashMismatch,2=IoError) || saved_path_utf8`
    FileVerified {
        file_idx: u32,
        status: BulkVerifyStatus,
        saved_path: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BulkVerifyStatus {
    Ok = 0,
    HashMismatch = 1,
    IoError = 2,
}

impl BulkVerifyStatus {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::HashMismatch,
            _ => Self::IoError,
        }
    }
}

impl BulkRecord {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::FileChunk {
                file_idx,
                offset,
                data,
            } => {
                let mut buf = Vec::with_capacity(1 + 4 + 8 + data.len());
                buf.push(0x01);
                buf.extend_from_slice(&file_idx.to_be_bytes());
                buf.extend_from_slice(&offset.to_be_bytes());
                buf.extend_from_slice(data);
                buf
            }
            Self::FileEnd {
                file_idx,
                total_bytes,
                blake3_digest,
            } => {
                let mut buf = Vec::with_capacity(1 + 4 + 8 + 32);
                buf.push(0x02);
                buf.extend_from_slice(&file_idx.to_be_bytes());
                buf.extend_from_slice(&total_bytes.to_be_bytes());
                buf.extend_from_slice(blake3_digest);
                buf
            }
            Self::FileVerified {
                file_idx,
                status,
                saved_path,
            } => {
                let path_bytes = saved_path.as_bytes();
                let mut buf = Vec::with_capacity(1 + 4 + 1 + path_bytes.len());
                buf.push(0x03);
                buf.extend_from_slice(&file_idx.to_be_bytes());
                buf.push(*status as u8);
                buf.extend_from_slice(path_bytes);
                buf
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::Truncated { needed: 1, got: 0 });
        }
        match bytes[0] {
            0x01 => {
                if bytes.len() < 13 {
                    return Err(WireError::Truncated {
                        needed: 13,
                        got: bytes.len(),
                    });
                }
                let file_idx = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                let offset = u64::from_be_bytes([
                    bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
                    bytes[12],
                ]);
                Ok(Self::FileChunk {
                    file_idx,
                    offset,
                    data: bytes[13..].to_vec(),
                })
            }
            0x02 => {
                if bytes.len() < 45 {
                    return Err(WireError::Truncated {
                        needed: 45,
                        got: bytes.len(),
                    });
                }
                let file_idx = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                let total_bytes = u64::from_be_bytes([
                    bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
                    bytes[12],
                ]);
                let mut blake3_digest = [0u8; 32];
                blake3_digest.copy_from_slice(&bytes[13..45]);
                Ok(Self::FileEnd {
                    file_idx,
                    total_bytes,
                    blake3_digest,
                })
            }
            0x03 => {
                if bytes.len() < 6 {
                    return Err(WireError::Truncated {
                        needed: 6,
                        got: bytes.len(),
                    });
                }
                let file_idx = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                let status = BulkVerifyStatus::from_u8(bytes[5]);
                let saved_path = String::from_utf8(bytes[6..].to_vec())?;
                Ok(Self::FileVerified {
                    file_idx,
                    status,
                    saved_path,
                })
            }
            tag => Err(WireError::UnknownBulkTag(tag)),
        }
    }
}

/// Scroll measurement unit for `KvmOp::MouseScroll`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ScrollUnit {
    WheelNotch = 0,
    SmoothPixel = 1,
}

impl ScrollUnit {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::SmoothPixel,
            _ => Self::WheelNotch,
        }
    }
}

/// Screen edge direction for `EnterScreen` / `LeaveScreen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ScreenEdge {
    Left = 0,
    Right = 1,
    Top = 2,
    Bottom = 3,
    Hotkey = 4,
}

impl ScreenEdge {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Left,
            1 => Self::Right,
            2 => Self::Top,
            3 => Self::Bottom,
            _ => Self::Hotkey,
        }
    }
}

/// Reason code for `KvmOp::ResetAllInputs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResetReason {
    PanicKey = 0,
    FocusSwitch = 1,
    ConfigReload = 2,
    Watchdog = 3,
}

impl ResetReason {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::PanicKey,
            1 => Self::FocusSwitch,
            2 => Self::ConfigReload,
            _ => Self::Watchdog,
        }
    }
}

/// Compact binary KVM operation payload (`PROTOCOL.md §6.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvmOp {
    /// `0x01`: `dx: i16`, `dy: i16`, `rem_x_q7: i8`, `rem_y_q7: i8` (6 B)
    MouseMoveRel {
        dx: i16,
        dy: i16,
        rem_x_q7: i8,
        rem_y_q7: i8,
    },
    /// `0x02`: `norm_x: u16`, `norm_y: u16`, `display_idx: u8` (5 B)
    MouseMoveAbs {
        norm_x: u16,
        norm_y: u16,
        display_idx: u8,
    },
    /// `0x03`: `button: u8`, `down: u8`, `mods: u16` (4 B)
    MouseButton {
        button: u8,
        down: bool,
        mods: u16,
    },
    /// `0x04`: `dx_q4: i16`, `dy_q4: i16`, `unit: u8` (5 B)
    MouseScroll {
        dx_q4: i16,
        dy_q4: i16,
        unit: ScrollUnit,
    },
    /// `0x05`: `hid_page: u16`, `hid_usage: u16`, `down: u8`, `mods: u16` (7 B)
    KeyEvent {
        hid_page: u16,
        hid_usage: u16,
        down: bool,
        mods: u16,
    },
    /// `0x06`: `edge: u8`, `pos_norm: u16`, `display_idx: u8`, `mods: u16` (6 B)
    EnterScreen {
        edge: ScreenEdge,
        pos_norm: u16,
        display_idx: u8,
        mods: u16,
    },
    /// `0x07`: `edge: u8`, `pos_norm: u16` (3 B)
    LeaveScreen { edge: ScreenEdge, pos_norm: u16 },
    /// `0x08`: `reason: u8` (1 B)
    ResetAllInputs { reason: ResetReason },
    /// `0x09`: `orig_trace_id: u32`, `handle_delay_us: u32`, `cursor_x: i32`, `cursor_y: i32`, `clamped_edge: u8`, `ok: u8` (18 B)
    TelemetryAck {
        orig_trace_id: u32,
        handle_delay_us: u32,
        cursor_x: i32,
        cursor_y: i32,
        clamped_edge: u8,
        ok: bool,
    },
    /// Forward-compatible unknown opcode skipped using header `payload_len`.
    Unknown { opcode: u8, payload: Vec<u8> },
}

impl KvmOp {
    pub fn opcode(&self) -> u8 {
        match self {
            Self::MouseMoveRel { .. } => 0x01,
            Self::MouseMoveAbs { .. } => 0x02,
            Self::MouseButton { .. } => 0x03,
            Self::MouseScroll { .. } => 0x04,
            Self::KeyEvent { .. } => 0x05,
            Self::EnterScreen { .. } => 0x06,
            Self::LeaveScreen { .. } => 0x07,
            Self::ResetAllInputs { .. } => 0x08,
            Self::TelemetryAck { .. } => 0x09,
            Self::Unknown { opcode, .. } => *opcode,
        }
    }

    fn encode_payload(&self, out: &mut Vec<u8>) {
        match self {
            Self::MouseMoveRel {
                dx,
                dy,
                rem_x_q7,
                rem_y_q7,
            } => {
                out.extend_from_slice(&dx.to_be_bytes());
                out.extend_from_slice(&dy.to_be_bytes());
                out.push(*rem_x_q7 as u8);
                out.push(*rem_y_q7 as u8);
            }
            Self::MouseMoveAbs {
                norm_x,
                norm_y,
                display_idx,
            } => {
                out.extend_from_slice(&norm_x.to_be_bytes());
                out.extend_from_slice(&norm_y.to_be_bytes());
                out.push(*display_idx);
            }
            Self::MouseButton { button, down, mods } => {
                out.push(*button);
                out.push(u8::from(*down));
                out.extend_from_slice(&mods.to_be_bytes());
            }
            Self::MouseScroll { dx_q4, dy_q4, unit } => {
                out.extend_from_slice(&dx_q4.to_be_bytes());
                out.extend_from_slice(&dy_q4.to_be_bytes());
                out.push(*unit as u8);
            }
            Self::KeyEvent {
                hid_page,
                hid_usage,
                down,
                mods,
            } => {
                out.extend_from_slice(&hid_page.to_be_bytes());
                out.extend_from_slice(&hid_usage.to_be_bytes());
                out.push(u8::from(*down));
                out.extend_from_slice(&mods.to_be_bytes());
            }
            Self::EnterScreen {
                edge,
                pos_norm,
                display_idx,
                mods,
            } => {
                out.push(*edge as u8);
                out.extend_from_slice(&pos_norm.to_be_bytes());
                out.push(*display_idx);
                out.extend_from_slice(&mods.to_be_bytes());
            }
            Self::LeaveScreen { edge, pos_norm } => {
                out.push(*edge as u8);
                out.extend_from_slice(&pos_norm.to_be_bytes());
            }
            Self::ResetAllInputs { reason } => {
                out.push(*reason as u8);
            }
            Self::TelemetryAck {
                orig_trace_id,
                handle_delay_us,
                cursor_x,
                cursor_y,
                clamped_edge,
                ok,
            } => {
                out.extend_from_slice(&orig_trace_id.to_be_bytes());
                out.extend_from_slice(&handle_delay_us.to_be_bytes());
                out.extend_from_slice(&cursor_x.to_be_bytes());
                out.extend_from_slice(&cursor_y.to_be_bytes());
                out.push(*clamped_edge);
                out.push(u8::from(*ok));
            }
            Self::Unknown { payload, .. } => {
                out.extend_from_slice(payload);
            }
        }
    }

    fn decode_payload(opcode: u8, payload: &[u8]) -> Result<Self, WireError> {
        let need = |n: usize| -> Result<(), WireError> {
            if payload.len() < n {
                Err(WireError::Truncated {
                    needed: n,
                    got: payload.len(),
                })
            } else {
                Ok(())
            }
        };

        match opcode {
            0x01 => {
                need(6)?;
                Ok(Self::MouseMoveRel {
                    dx: i16::from_be_bytes([payload[0], payload[1]]),
                    dy: i16::from_be_bytes([payload[2], payload[3]]),
                    rem_x_q7: payload[4] as i8,
                    rem_y_q7: payload[5] as i8,
                })
            }
            0x02 => {
                need(5)?;
                Ok(Self::MouseMoveAbs {
                    norm_x: u16::from_be_bytes([payload[0], payload[1]]),
                    norm_y: u16::from_be_bytes([payload[2], payload[3]]),
                    display_idx: payload[4],
                })
            }
            0x03 => {
                need(4)?;
                Ok(Self::MouseButton {
                    button: payload[0],
                    down: payload[1] != 0,
                    mods: u16::from_be_bytes([payload[2], payload[3]]),
                })
            }
            0x04 => {
                need(5)?;
                Ok(Self::MouseScroll {
                    dx_q4: i16::from_be_bytes([payload[0], payload[1]]),
                    dy_q4: i16::from_be_bytes([payload[2], payload[3]]),
                    unit: ScrollUnit::from_u8(payload[4]),
                })
            }
            0x05 => {
                need(7)?;
                Ok(Self::KeyEvent {
                    hid_page: u16::from_be_bytes([payload[0], payload[1]]),
                    hid_usage: u16::from_be_bytes([payload[2], payload[3]]),
                    down: payload[4] != 0,
                    mods: u16::from_be_bytes([payload[5], payload[6]]),
                })
            }
            0x06 => {
                need(6)?;
                Ok(Self::EnterScreen {
                    edge: ScreenEdge::from_u8(payload[0]),
                    pos_norm: u16::from_be_bytes([payload[1], payload[2]]),
                    display_idx: payload[3],
                    mods: u16::from_be_bytes([payload[4], payload[5]]),
                })
            }
            0x07 => {
                need(3)?;
                Ok(Self::LeaveScreen {
                    edge: ScreenEdge::from_u8(payload[0]),
                    pos_norm: u16::from_be_bytes([payload[1], payload[2]]),
                })
            }
            0x08 => {
                need(1)?;
                Ok(Self::ResetAllInputs {
                    reason: ResetReason::from_u8(payload[0]),
                })
            }
            0x09 => {
                need(18)?;
                Ok(Self::TelemetryAck {
                    orig_trace_id: u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]),
                    handle_delay_us: u32::from_be_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]),
                    cursor_x: i32::from_be_bytes([
                        payload[8], payload[9], payload[10], payload[11],
                    ]),
                    cursor_y: i32::from_be_bytes([
                        payload[12], payload[13], payload[14], payload[15],
                    ]),
                    clamped_edge: payload[16],
                    ok: payload[17] != 0,
                })
            }
            other => Ok(Self::Unknown {
                opcode: other,
                payload: payload.to_vec(),
            }),
        }
    }
}

/// Binary `KvmFrame` carried identically on Fast-Path UDP and `FLAG_KVM_BIN` Control TCP fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvmFrame {
    pub kvm_flags: u8,
    pub trace_id: u32,
    pub sender_mono_us: u32,
    pub op: KvmOp,
}

impl KvmFrame {
    pub fn new(trace_id: u32, sender_mono_us: u32, op: KvmOp) -> Self {
        Self {
            kvm_flags: 0,
            trace_id,
            sender_mono_us,
            op,
        }
    }

    pub fn with_flags(mut self, flags: u8) -> Self {
        self.kvm_flags = flags;
        self
    }

    pub fn want_telemetry_ack(&self) -> bool {
        (self.kvm_flags & KVM_FLAG_WANT_TELEMETRY_ACK) != 0
    }

    pub fn is_synthetic(&self) -> bool {
        (self.kvm_flags & KVM_FLAG_SYNTHETIC_AGENT_INJECT) != 0
    }

    /// Encodes header (12 bytes BE) + payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(20);
        self.op.encode_payload(&mut payload);
        let payload_len = payload.len() as u16;

        let mut out = Vec::with_capacity(KVM_FRAME_HEADER_LEN + payload.len());
        out.push(self.op.opcode());
        out.push(self.kvm_flags);
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.trace_id.to_be_bytes());
        out.extend_from_slice(&self.sender_mono_us.to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    /// Decodes a single `KvmFrame` from `bytes`, returning `(frame, bytes_consumed)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), WireError> {
        if bytes.len() < KVM_FRAME_HEADER_LEN {
            return Err(WireError::Truncated {
                needed: KVM_FRAME_HEADER_LEN,
                got: bytes.len(),
            });
        }
        let opcode = bytes[0];
        let kvm_flags = bytes[1];
        let payload_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let trace_id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let sender_mono_us = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let total = KVM_FRAME_HEADER_LEN + payload_len;
        if bytes.len() < total {
            return Err(WireError::Truncated {
                needed: total,
                got: bytes.len(),
            });
        }
        let op = KvmOp::decode_payload(opcode, &bytes[KVM_FRAME_HEADER_LEN..total])?;
        Ok((
            Self {
                kvm_flags,
                trace_id,
                sender_mono_us,
                op,
            },
            total,
        ))
    }

    /// Decodes all concatenated `KvmFrame`s from a buffer (used on TCP fallback).
    pub fn decode_all(mut bytes: &[u8]) -> Result<Vec<Self>, WireError> {
        let mut frames = Vec::new();
        while !bytes.is_empty() {
            let (frame, consumed) = Self::decode(bytes)?;
            frames.push(frame);
            bytes = &bytes[consumed..];
        }
        Ok(frames)
    }
}

pub const AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;
pub const AUDIO_CHANNELS: u8 = 2;
pub const AUDIO_FRAME_MS: u16 = 5;
pub const AUDIO_FRAME_SAMPLES: usize = 240;
pub const AUDIO_FRAME_PCM_BYTES: usize = 960;
pub const AUDIO_FRAME_HEADER_LEN: usize = 16;
pub const AUDIO_CODEC_PCM_S16LE: u8 = 1;
pub const AUDIO_FLAG_SILENCE_KEEPALIVE: u8 = 0x01;
pub const AUDIO_FLAG_STREAM_RESET: u8 = 0x02;

/// One FastPath datagram. Only header integers use network byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioFrame {
    pub flags: u8,
    pub codec: u8,
    pub channels: u8,
    pub sample_rate_hz: u32,
    pub stream_id: u32,
    pub seq: u32,
    pub pcm: Vec<u8>,
}

impl AudioFrame {
    pub fn pcm(stream_id: u32, seq: u32, flags: u8, pcm: Vec<u8>) -> Self {
        Self {
            flags,
            codec: AUDIO_CODEC_PCM_S16LE,
            channels: AUDIO_CHANNELS,
            sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
            stream_id,
            seq,
            pcm,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(AUDIO_FRAME_HEADER_LEN + self.pcm.len());
        out.extend_from_slice(&[self.flags, self.codec, self.channels, 0]);
        out.extend_from_slice(&self.sample_rate_hz.to_be_bytes());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.pcm);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < AUDIO_FRAME_HEADER_LEN {
            return Err(WireError::Truncated {
                needed: AUDIO_FRAME_HEADER_LEN,
                got: bytes.len(),
            });
        }
        let pcm = &bytes[AUDIO_FRAME_HEADER_LEN..];
        let word = |offset| u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let flags = bytes[0];
        if bytes[1] != AUDIO_CODEC_PCM_S16LE
            || bytes[2] != AUDIO_CHANNELS
            || word(4) != AUDIO_SAMPLE_RATE_HZ
            || bytes[3] != 0
            || flags & !(AUDIO_FLAG_SILENCE_KEEPALIVE | AUDIO_FLAG_STREAM_RESET) != 0
        {
            return Err(WireError::InvalidAudio("unsupported format or flags"));
        }
        let expected = if flags & AUDIO_FLAG_SILENCE_KEEPALIVE != 0 {
            0
        } else {
            AUDIO_FRAME_PCM_BYTES
        };
        if pcm.len() != expected {
            return Err(WireError::InvalidAudio("wrong PCM length"));
        }
        Ok(Self::pcm(word(8), word(12), flags, pcm.to_vec()))
    }
}

#[test]
fn audio_datagram_layout_and_bounds() {
    let frame = AudioFrame::pcm(0x01020304, 7, AUDIO_FLAG_STREAM_RESET, vec![42; 960]);
    let bytes = frame.encode();
    assert_eq!(
        &bytes[..16],
        &[2, 1, 2, 0, 0, 0, 187, 128, 1, 2, 3, 4, 0, 0, 0, 7]
    );
    assert_eq!(AudioFrame::decode(&bytes).unwrap(), frame);
    let silent = AudioFrame::pcm(1, 8, AUDIO_FLAG_SILENCE_KEEPALIVE, vec![]);
    assert_eq!(AudioFrame::decode(&silent.encode()).unwrap(), silent);
    for len in [0, 15, 16, 975, 977, 4113] {
        let mut bad = bytes.clone();
        bad.resize(len, 0);
        assert!(AudioFrame::decode(&bad).is_err());
    }
    assert_eq!(
        UdpPktKind::try_from(0x20).unwrap(),
        UdpPktKind::FastPathAudio
    );
}
