use lanx_proto::rpc::{ManagedMountStatus, MountRuntimeState};
use lanx_proto::{LanxError, VfsConfig, VfsMountConfig};

/// Host integration for virtual drive mounts. Callers run these methods on blocking workers.
pub trait MountController: Send + Sync {
    fn reconcile(&self, mounts: &[VfsMountConfig], vfs_cfg: &VfsConfig) -> Vec<ManagedMountStatus>;
    fn status(&self, mounts: &[VfsMountConfig], vfs_cfg: &VfsConfig) -> Vec<ManagedMountStatus>;
    fn available_drives(&self) -> Vec<String>;
    fn open_drive(&self, drive: &str) -> Result<(), LanxError>;
    fn unmount_all(&self);
}

pub(crate) fn normalize_drive(drive: &str) -> Option<String> {
    match drive.as_bytes() {
        [letter, b':'] | [letter, b':', b'\\'] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:", letter.to_ascii_uppercase() as char))
        }
        _ => None,
    }
}

pub(crate) fn openable_drive(drive: &str) -> Result<String, LanxError> {
    normalize_drive(drive)
        .filter(|_| drive.len() == 2)
        .ok_or_else(|| LanxError::invalid_request("expected a drive letter such as G:"))
}

pub(crate) fn mount_status(
    mount: &VfsMountConfig,
    vfs_cfg: &VfsConfig,
    state: MountRuntimeState,
    message: Option<String>,
) -> ManagedMountStatus {
    let enabled = vfs_cfg.enabled && mount.enabled;
    ManagedMountStatus {
        device: mount.device.clone(),
        drive: normalize_drive(&mount.drive).unwrap_or_else(|| mount.drive.clone()),
        label: mount.label.clone().unwrap_or_else(|| mount.device.clone()),
        enabled: mount.enabled,
        state: if enabled {
            state
        } else {
            MountRuntimeState::Disabled
        },
        message: if enabled { message } else { None },
    }
}
