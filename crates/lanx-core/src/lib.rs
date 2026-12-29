//! Core daemon engine: live hot-reload `ConfigStore`, zero-approval `FileTransferManager`,
//! `ClipboardSync`, and cross-peer `EngineControl` RPC router.

pub mod android_adb;
pub mod clipboard_sync;
pub mod config_store;
pub mod engine;
pub mod kvm_bridge;
mod known_peers;
mod mounts;
pub mod transfer;
mod vfs;
pub mod win_autostart;
#[cfg(windows)]
pub mod win_tray;
#[cfg(all(windows, target_pointer_width = "64"))]
pub mod winfsp;

pub use clipboard_sync::ClipboardSync;
pub use config_store::{atomic_write_file, ConfigStore};
pub use engine::{audio, LanxEngine, ResolvedDevice};
pub use kvm_bridge::{KvmBridge, HEARTBEAT_INTERVAL_MS};
pub use mounts::MountController;
pub use transfer::{
    expand_download_dir, resolve_conflict_path, sanitize_rel_path, FileTransferManager,
};
