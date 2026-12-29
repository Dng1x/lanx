use std::fmt;
use std::str::FromStr;

use rand::RngCore;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Error parsing a strongly typed identifier (`NodeId` or `TransferId`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdParseError {
    #[error("invalid prefix: expected '{expected}', got '{got}'")]
    InvalidPrefix { expected: &'static str, got: String },
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid byte length: expected {expected}, got {got}")]
    InvalidLength { expected: usize, got: usize },
}

/// 16-byte stable node identifier derived from the first 16 bytes of `BLAKE3(ed25519_pubkey)`.
///
/// Formats as `n-<32 lowercase hex chars>` in human-readable formats (JSON/TOML/Display),
/// and as raw 16 bytes in compact binary formats (MessagePack).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NodeId([u8; 16]);

impl NodeId {
    /// Derives a `NodeId` from a 32-byte Ed25519 verifying key.
    pub fn from_ed25519_pubkey(pubkey: &[u8; 32]) -> Self {
        let hash = blake3::hash(pubkey);
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        Self(out)
    }

    /// Generates a random `NodeId` (primarily for tests and mocks).
    pub fn new_random() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns the canonical `n-<32hex>` representation.
    pub fn to_canonical_string(&self) -> String {
        format!("n-{}", hex::encode(self.0))
    }

    /// Returns a compact `n-<16hex>` display prefix.
    pub fn short_display(&self) -> String {
        let full = hex::encode(self.0);
        format!("n-{}", &full[..16])
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "n-{}", hex::encode(self.0))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId(n-{})", hex::encode(self.0))
    }
}

impl FromStr for NodeId {
    type Err = IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s.strip_prefix("n-").unwrap_or(s);
        let bytes = hex::decode(hex_part).map_err(|e| IdParseError::InvalidHex(e.to_string()))?;
        if bytes.len() != 16 {
            return Err(IdParseError::InvalidLength {
                expected: 16,
                got: bytes.len(),
            });
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl From<[u8; 16]> for NodeId {
    fn from(value: [u8; 16]) -> Self {
        Self(value)
    }
}

impl Serialize for NodeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_canonical_string())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NodeIdVisitor;
        impl<'de> Visitor<'de> for NodeIdVisitor {
            type Value = NodeId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a NodeId string 'n-<32hex>' or 16 raw bytes")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                NodeId::from_str(v).map_err(E::custom)
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() != 16 {
                    return Err(E::invalid_length(v.len(), &"16 bytes"));
                }
                let mut arr = [0u8; 16];
                arr.copy_from_slice(v);
                Ok(NodeId(arr))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut arr = [0u8; 16];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"16 bytes"))?;
                }
                Ok(NodeId(arr))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(NodeIdVisitor)
        } else {
            deserializer.deserialize_any(NodeIdVisitor)
        }
    }
}

/// Unique 16-byte file transfer identifier (`tx-<32hex>`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TransferId([u8; 16]);

impl TransferId {
    pub fn new_random() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// 8-hex-char suffix used in temporary `.lanx.part` staging filenames.
    pub fn short_id(&self) -> String {
        hex::encode(&self.0[..4])
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tx-{}", hex::encode(self.0))
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId(tx-{})", hex::encode(self.0))
    }
}

impl FromStr for TransferId {
    type Err = IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s.strip_prefix("tx-").unwrap_or(s);
        let bytes = hex::decode(hex_part).map_err(|e| IdParseError::InvalidHex(e.to_string()))?;
        if bytes.len() != 16 {
            return Err(IdParseError::InvalidLength {
                expected: 16,
                got: bytes.len(),
            });
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl Serialize for TransferId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for TransferId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TransferIdVisitor;
        impl<'de> Visitor<'de> for TransferIdVisitor {
            type Value = TransferId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a TransferId string 'tx-<32hex>' or 16 raw bytes")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                TransferId::from_str(v).map_err(E::custom)
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() != 16 {
                    return Err(E::invalid_length(v.len(), &"16 bytes"));
                }
                let mut arr = [0u8; 16];
                arr.copy_from_slice(v);
                Ok(TransferId(arr))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut arr = [0u8; 16];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"16 bytes"))?;
                }
                Ok(TransferId(arr))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(TransferIdVisitor)
        } else {
            deserializer.deserialize_any(TransferIdVisitor)
        }
    }
}

/// 32-bit monotonic trace identifier correlating KVM capture, transform, and remote `TelemetryAck`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TraceId(pub u32);

impl TraceId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl From<u32> for TraceId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<TraceId> for u32 {
    fn from(value: TraceId) -> Self {
        value.0
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Forward-compatible peer OS / platform classification.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PlatformKind {
    Windows,
    Macos,
    Android,
    Linux,
    Other(String),
}

impl PlatformKind {
    /// Detects the compile-time target platform.
    pub fn current() -> Self {
        #[cfg(all(target_os = "windows", not(feature = "android-pal")))]
        {
            Self::Windows
        }
        #[cfg(all(target_os = "macos", not(feature = "android-pal")))]
        {
            Self::Macos
        }
        #[cfg(any(target_os = "android", feature = "android-pal"))]
        {
            Self::Android
        }
        #[cfg(all(
            target_os = "linux",
            not(any(target_os = "android", feature = "android-pal"))
        ))]
        {
            Self::Linux
        }
        #[cfg(not(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "android",
            feature = "android-pal",
            target_os = "linux"
        )))]
        {
            Self::Other(std::env::consts::OS.to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Android => "android",
            Self::Linux => "linux",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn parse_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "windows" | "win" | "win32" => Self::Windows,
            "macos" | "mac" | "darwin" | "osx" => Self::Macos,
            "android" => Self::Android,
            "linux" => Self::Linux,
            other => Self::Other(other.to_string()),
        }
    }
}

impl Default for PlatformKind {
    fn default() -> Self {
        Self::current()
    }
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PlatformKind {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse_lossy(s))
    }
}

impl Serialize for PlatformKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PlatformKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::parse_lossy(&s))
    }
}
